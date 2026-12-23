import type { ImapFlow } from 'imapflow';
import { simpleParser, type AddressObject } from 'mailparser';
import MailComposer from 'nodemailer/lib/mail-composer/index.js';
import type { Config, MailboxConfig } from '../config.js';
import { readAttachment, UnreadableAttachment, type ReadableAttachment } from './attachment.js';
import type { ImapConnection } from './client.js';
import { quoteReply, replyRecipients, replySubject, type Address } from './reply.js';

export interface MessageSummary {
  mailbox: string;
  uid: number;
  folder: string;
  messageId: string | undefined;
  date: string | undefined;
  from: string | undefined;
  to: string | undefined;
  subject: string | undefined;
  unseen: boolean;
  answered: boolean;
  flagged: boolean;
  hasAttachments: boolean;
  sizeBytes: number | undefined;
}

export interface MessageDetail extends MessageSummary {
  cc: string | undefined;
  replyTo: string | undefined;
  inReplyTo: string | undefined;
  references: string[];
  body: string;
  bodyTruncated: boolean;
  attachments: AttachmentInfo[];
}

export interface AttachmentInfo {
  /** IMAP part number, what get_attachment takes. Absent only when the MIME was too broken to address. */
  part?: string;
  filename: string | undefined;
  contentType: string;
  sizeBytes: number;
  /** Shown in the body rather than offered as a file, e.g. a pasted screenshot or a logo. */
  inline?: true;
}

export interface SavedDraft {
  folder: string;
  uid: number | undefined;
  to: string[];
  cc: string[];
  subject: string;
}

export interface UpdatedDraft extends SavedDraft {
  bcc: string[];
  /** Names of every file on the draft now. */
  attachments: string[];
  replacedUid: number;
  warnings?: string[];
}

type MailAttachment = NonNullable<MailComposer.Options['attachments']>[number];

/** A text part chosen out of BODYSTRUCTURE, addressed by its IMAP part number. */
interface TextPart {
  part: string;
  type: string;
}

/** A rendered message body, however it was obtained. */
interface RenderedBody {
  text: string;
  truncated: boolean;
  /** Set only by the full-parse fallback, which already holds them. */
  attachments?: MessageDetail['attachments'];
}

/** A file to put on a draft: one from a message in the same mailbox, or new content. */
export type DraftFile =
  | { from: { folder: string; uid: number; part: string }; filename?: string }
  | { filename: string; content: Buffer };

/** About 25 MB once base64-encoded, which is where most mail servers stop. */
const MAX_DRAFT_FILES_BYTES = 18 * 1024 * 1024;

export class MailboxError extends Error {}

/** A bare file name: no path, no control characters. */
function cleanFilename(name: string): string {
  return name.replace(/^.*[\\/]/, '').replace(/[\u0000-\u001f\u007f]/g, '').trim();
}

function addressText(a: unknown): string | undefined {
  if (!a) return undefined;
  const list = Array.isArray(a) ? a : [a];
  const parts = list
    .map((entry) => {
      const e = entry as { name?: string; address?: string };
      if (!e?.address) return undefined;
      return e.name ? `${e.name} <${e.address}>` : e.address;
    })
    .filter(Boolean);
  return parts.length > 0 ? parts.join(', ') : undefined;
}

/** Envelope addresses, without the entries that carry no address (group syntax). */
function envelopeAddresses(list: Array<{ name?: string; address?: string }> | undefined): Address[] {
  return (list ?? []).flatMap((a) => (a.address ? [{ name: a.name ?? '', address: a.address }] : []));
}

/** The same for a header mailparser read, with groups flattened into their members. */
function headerAddresses(field: AddressObject | AddressObject[] | undefined): Address[] {
  const objects = Array.isArray(field) ? field : field ? [field] : [];
  return objects.flatMap((o) => o.value.flatMap((a) => envelopeAddresses(a.group ?? [a])));
}

const showAddress = (a: Address): string => (a.name ? `${a.name} <${a.address}>` : a.address);

export class Mailbox {
  constructor(
    private readonly cfg: Config,
    readonly box: MailboxConfig,
    private readonly conn: ImapConnection
  ) {}

  get id(): string {
    return this.box.id;
  }

  /** Throws unless the folder is inside this mailbox's allowlist. */
  private assertAllowed(folder: string): string {
    const allowed = this.box.allowedFolders;
    if (allowed.length > 0 && !allowed.includes(folder)) {
      throw new MailboxError(
        `Folder "${folder}" is not in the allowlist for mailbox "${this.box.id}" (${allowed.join(', ')})`
      );
    }
    return folder;
  }

  async listFolders(): Promise<Array<{ path: string; name: string; specialUse?: string }>> {
    const list = await this.conn.withClient((c) => c.list());
    const allowed = this.box.allowedFolders;
    return list
      .filter((m) => !m.flags?.has('\\Noselect'))
      .filter((m) => allowed.length === 0 || allowed.includes(m.path))
      .map((m) => ({
        path: m.path,
        name: m.name,
        ...(m.specialUse ? { specialUse: m.specialUse } : {})
      }));
  }

  async search(params: {
    folder: string;
    since?: string;
    before?: string;
    from?: string;
    to?: string;
    subject?: string;
    text?: string;
    unseenOnly?: boolean;
    limit?: number;
  }): Promise<MessageSummary[]> {
    const folder = this.assertAllowed(params.folder);
    const limit = Math.min(params.limit ?? 25, this.cfg.MAX_SEARCH_RESULTS);

    const query: Record<string, unknown> = {};
    const header: Record<string, string> = {};
    if (params.since) query.since = this.parseDate(params.since, 'since');
    if (params.before) query.before = this.parseDate(params.before, 'before');
    // HEADER <field> <value> is substring matching on every RFC 3501 server.
    // The bare FROM/TO keys are interpreted more loosely by some servers
    // (GreenMail, for one, matches whole addresses only), so prefer HEADER.
    if (params.from) header.from = params.from;
    if (params.to) header.to = params.to;
    if (Object.keys(header).length > 0) query.header = header;
    if (params.subject) query.subject = params.subject;
    if (params.text) query.body = params.text;
    if (params.unseenOnly) query.seen = false;
    if (Object.keys(query).length === 0) query.all = true;

    return this.conn.withFolder(folder, true, async (client) => {
      const uids = (await client.search(query, { uid: true })) || [];
      if (uids.length === 0) return [];
      // Newest first, then cap. Fetching only what we return keeps the
      // response small enough for a triage prompt.
      const wanted = [...uids].sort((a, b) => b - a).slice(0, limit);

      const out: MessageSummary[] = [];
      for await (const msg of client.fetch(
        wanted,
        { uid: true, envelope: true, flags: true, size: true, bodyStructure: true },
        { uid: true }
      )) {
        out.push(this.toSummary(folder, msg));
      }
      out.sort((a, b) => (b.date ?? '').localeCompare(a.date ?? ''));
      return out;
    });
  }

  /**
   * Fetches one message without pulling its attachments over the wire: the
   * envelope, structure and threading headers first, then only the text part
   * the structure points at. A 25 MB message with a 3 kB body costs 3 kB.
   */
  async getMessage(folder: string, uid: number): Promise<MessageDetail> {
    return (await this.fetchMessage(folder, uid)).detail;
  }

  /** getMessage, plus the envelope with its addresses still structured. */
  private async fetchMessage(folder0: string, uid: number): Promise<{ detail: MessageDetail; envelope: any }> {
    const folder = this.assertAllowed(folder0);
    return this.conn.withFolder(folder, true, async (client) => {
      const msg = await client.fetchOne(
        String(uid),
        {
          uid: true,
          envelope: true,
          flags: true,
          size: true,
          bodyStructure: true,
          // References is what getThread walks, and the envelope omits it.
          headers: ['references', 'in-reply-to']
        },
        { uid: true }
      );
      if (!msg) {
        throw new MailboxError(`No message with UID ${uid} in "${folder}"`);
      }

      const textPart = this.pickTextPart(msg.bodyStructure);
      const rendered = textPart
        ? await this.downloadTextPart(client, uid, textPart)
        : await this.parseWholeMessage(client, uid, folder);

      const overCap = rendered.text.length > this.cfg.MAX_BODY_CHARS;
      const bodyTruncated = overCap || rendered.truncated;
      const text = overCap ? rendered.text.slice(0, this.cfg.MAX_BODY_CHARS) : rendered.text;

      // The structure's list carries part numbers, so it wins over the parser's.
      const listed = this.collectAttachments(msg.bodyStructure);
      const detail: MessageDetail = {
        ...this.toSummary(folder, msg),
        cc: addressText(msg.envelope?.cc),
        replyTo: addressText(msg.envelope?.replyTo),
        inReplyTo: msg.envelope?.inReplyTo ?? undefined,
        references: this.parseReferences(msg.headers),
        body: bodyTruncated ? `${text}\n\n[truncated]` : text,
        bodyTruncated,
        attachments: listed.length > 0 ? listed : (rendered.attachments ?? [])
      };
      return { detail, envelope: msg.envelope };
    });
  }

  /**
   * Downloads one attachment, by the part number get_message lists it under,
   * and turns it into text or an image. Only listed parts can be named, and the
   * size cap holds on the wire too, since the structure's size is only a claim.
   */
  async getAttachment(
    folder0: string,
    uid: number,
    part: string
  ): Promise<{ info: AttachmentInfo; bytes: Buffer; content: ReadableAttachment }> {
    const { info, bytes, charset } = await this.downloadAttachment(folder0, uid, part);
    // Outside the folder lock: a slow PDF must not hold up the mailbox.
    try {
      return { info, bytes, content: await readAttachment(bytes, { ...info, charset }) };
    } catch (err) {
      if (err instanceof UnreadableAttachment) throw new MailboxError(`${info.filename ?? part}: ${err.message}`);
      throw err;
    }
  }

  private async downloadAttachment(
    folder0: string,
    uid: number,
    part: string
  ): Promise<{ info: AttachmentInfo; bytes: Buffer; charset: string | undefined }> {
    const folder = this.assertAllowed(folder0);
    const max = this.cfg.MAX_ATTACHMENT_BYTES;
    const tooLarge = (size: string) =>
      new MailboxError(`Attachment ${part} is ${size} bytes; the limit is ${max} (MAX_ATTACHMENT_BYTES)`);

    return this.conn.withFolder(folder, true, async (client) => {
      const msg = await client.fetchOne(String(uid), { uid: true, bodyStructure: true }, { uid: true });
      if (!msg) throw new MailboxError(`No message with UID ${uid} in "${folder}"`);
      const all = this.collectAttachments(msg.bodyStructure);
      const info = all.find((a) => a.part === part);
      if (!info) {
        const have = all.map((a) => `${a.part} (${a.filename ?? a.contentType})`).join(', ');
        throw new MailboxError(`Message ${uid} has no attachment with part "${part}". It has: ${have || 'none'}`);
      }
      // The estimate counts base64 line breaks, so leave it some slack.
      if (info.sizeBytes > max * 1.05) throw tooLarge(`about ${info.sizeBytes}`);

      const { content, meta } = await client.download(String(uid), part, {
        uid: true,
        maxBytes: max + 1,
        chunkSize: 1024 * 1024
      });
      const chunks: Buffer[] = [];
      for await (const chunk of content ?? []) chunks.push(Buffer.from(chunk));
      const bytes = Buffer.concat(chunks);
      if (bytes.length > max) throw tooLarge(`over ${max}`);
      return { info: { ...info, sizeBytes: bytes.length }, bytes, charset: meta?.charset };
    });
  }

  /**
   * Puts files on a draft. A file from another message has to come from this
   * mailbox: a connection with several must not carry data between them.
   */
  async attachToDraft(uid: number, files: DraftFile[]): Promise<UpdatedDraft> {
    const max = this.cfg.MAX_ATTACHMENT_BYTES;
    const add: MailAttachment[] = [];
    let total = 0;
    for (const f of files) {
      if ('from' in f) {
        const { info, bytes, charset } = await this.downloadAttachment(f.from.folder, f.from.uid, f.from.part);
        const fallback = info.contentType === 'message/rfc822' ? 'message.eml' : 'attachment';
        add.push({
          filename: cleanFilename(f.filename ?? info.filename ?? '') || fallback,
          content: bytes,
          contentType: charset ? `${info.contentType}; charset=${charset}` : info.contentType,
          contentDisposition: 'attachment'
        });
        total += bytes.length;
      } else {
        const filename = cleanFilename(f.filename);
        if (!filename) throw new MailboxError(`"${f.filename}" is not a usable file name`);
        if (f.content.length > max) {
          throw new MailboxError(`${filename} is ${f.content.length} bytes; the limit is ${max} (MAX_ATTACHMENT_BYTES)`);
        }
        // The content type follows from the extension.
        add.push({ filename, content: f.content, contentDisposition: 'attachment' });
        total += f.content.length;
      }
      this.checkDraftSize(total);
    }
    return this.updateDraft({ uid, addFiles: add });
  }

  private checkDraftSize(bytes: number): void {
    const limit = Math.max(MAX_DRAFT_FILES_BYTES, this.cfg.MAX_ATTACHMENT_BYTES);
    if (bytes > limit) {
      throw new MailboxError(`The attachments would total ${bytes} bytes; a draft can carry at most ${limit}. Nothing was changed.`);
    }
  }

  /**
   * Collects the conversation around a message using Message-ID/References,
   * which is what mail clients thread on. Subject matching is deliberately not
   * used: it produces false joins on things like "Re: invoice".
   */
  async getThread(folder0: string, uid: number): Promise<MessageSummary[]> {
    const folder = this.assertAllowed(folder0);
    const seed = await this.getMessage(folder, uid);
    const root = seed.references[0] ?? seed.messageId;
    if (!root) return [seed];

    return this.conn.withFolder(folder, true, async (client) => {
      const uids = new Set<number>([uid]);
      const queries: Array<{ header: Record<string, string> }> = [
        { header: { 'message-id': root } },
        { header: { references: root } }
      ];
      for (const q of queries) {
        const found = (await client.search(q, { uid: true })) || [];
        for (const u of found) uids.add(u);
      }

      const wanted = [...uids].sort((a, b) => a - b).slice(0, this.cfg.MAX_SEARCH_RESULTS);
      const out: MessageSummary[] = [];
      for await (const msg of client.fetch(
        wanted,
        { uid: true, envelope: true, flags: true, size: true, bodyStructure: true },
        { uid: true }
      )) {
        out.push(this.toSummary(folder, msg));
      }
      out.sort((a, b) => (a.date ?? '').localeCompare(b.date ?? ''));
      return out;
    });
  }

  /**
   * Appends a message to the Drafts folder with the \Draft flag. Nothing here
   * sends; a draft only leaves the mailbox through send_draft, for mailboxes
   * granted that separately.
   */
  async createDraft(params: {
    to: string[];
    cc?: string[];
    subject: string;
    body: string;
    inReplyToUid?: number;
    inReplyToFolder?: string;
  }): Promise<SavedDraft> {
    let threading = {};
    if (params.inReplyToUid !== undefined) {
      threading = this.threadingFor(await this.getMessage(params.inReplyToFolder ?? 'INBOX', params.inReplyToUid));
    }
    return this.saveDraft({
      from: this.fromHeader(),
      to: params.to,
      cc: params.cc ?? [],
      subject: params.subject,
      text: params.body,
      ...threading
    });
  }

  /**
   * Saves a reply as a draft, working out recipients, subject, threading and
   * the quoted original from the message itself.
   */
  async createReply(params: {
    folder: string;
    uid: number;
    body: string;
    replyAll?: boolean;
    quote?: boolean;
  }): Promise<SavedDraft> {
    const { detail, envelope } = await this.fetchMessage(params.folder, params.uid);
    const { to, cc } = replyRecipients(
      {
        from: envelopeAddresses(envelope?.from),
        replyTo: envelopeAddresses(envelope?.replyTo),
        to: envelopeAddresses(envelope?.to),
        cc: envelopeAddresses(envelope?.cc)
      },
      this.box.address,
      params.replyAll ?? false
    );
    if (to.length === 0) {
      throw new MailboxError(`Message ${params.uid} has no address to reply to; use create_draft with explicit recipients`);
    }
    return this.saveDraft({
      from: this.fromHeader(),
      to,
      cc,
      subject: replySubject(detail.subject),
      text: params.quote === false ? params.body : quoteReply(params.body, detail),
      ...this.threadingFor(detail)
    });
  }

  /**
   * Changes a draft. IMAP messages cannot be edited, so this saves a new version
   * and only then takes the old one out, the way mail clients do. What is not
   * being changed carries over: Bcc, threading, attachments, and an HTML body
   * unless the text is replaced.
   */
  async updateDraft(params: {
    uid: number;
    to?: string[];
    cc?: string[];
    subject?: string;
    body?: string;
    /** File names, as get_message and this method's result list them. */
    removeAttachments?: string[];
    addFiles?: MailAttachment[];
  }): Promise<UpdatedDraft> {
    const { uid: _uid, ...changes } = params;
    if (Object.values(changes).every((v) => v === undefined)) {
      throw new MailboxError('Nothing to change: pass to, cc, subject, body and/or remove_attachments.');
    }
    const { folder, source, isDraft } = await this.loadDraft(params.uid);
    // Real mail can be filed in the Drafts folder too, and replacing deletes.
    if (!isDraft) {
      throw new MailboxError(`Message ${params.uid} in "${folder}" is not flagged as a draft, so it will not be replaced`);
    }
    const old = await simpleParser(source, {
      skipHtmlToText: true,
      skipTextToHtml: true,
      skipImageLinks: true
    });
    const type = (old.headers.get('content-type') as { value?: string } | undefined)?.value ?? '';
    if (/^multipart\/(signed|encrypted)$/i.test(type)) {
      throw new MailboxError(`Draft ${params.uid} is signed or encrypted; edit it in the mail client that wrote it`);
    }
    // The parser folds an inline embedded message into the body text, which
    // would mangle the draft on the way back out.
    const embeds = /^content-type:\s*message\//im.test(source.toString('latin1'));
    if (embeds && !old.attachments.some((a) => a.contentType.startsWith('message/'))) {
      throw new MailboxError(`Draft ${params.uid} has another message embedded in it; edit it in a mail client`);
    }

    const nameOf = (a: { filename?: string; contentType: string }) => a.filename ?? a.contentType;
    const remove = new Set(params.removeAttachments ?? []);
    const names = old.attachments.map(nameOf);
    const missing = [...remove].filter((n) => !names.includes(n));
    if (missing.length > 0) {
      throw new MailboxError(
        `Draft ${params.uid} has no attachment named ${missing.join(', ')}. It has: ${names.join(', ') || 'none'}`
      );
    }
    const kept = old.attachments.filter((a) => !remove.has(nameOf(a)));
    const added = params.addFiles ?? [];
    if (added.length > 0) {
      this.checkDraftSize([...kept, ...added].reduce((sum, a) => sum + (a.content as Buffer).length, 0));
    }

    const newBody = params.body !== undefined;
    const warnings: string[] = [];
    if (newBody && old.html) warnings.push('The draft had a formatted (HTML) body; it is now plain text.');

    const to = params.to ?? headerAddresses(old.to);
    const cc = params.cc ?? headerAddresses(old.cc);
    const bcc = headerAddresses(old.bcc);
    const from = headerAddresses(old.from);
    const replyTo = headerAddresses(old.replyTo);
    const references = [old.references ?? []].flat().join(' ');
    const saved = await this.saveDraft({
      from: from[0] ?? this.fromHeader(),
      to,
      cc,
      bcc,
      ...(replyTo.length > 0 ? { replyTo } : {}),
      subject: params.subject ?? old.subject ?? '',
      text: newBody ? params.body : old.text,
      ...(!newBody && old.html ? { html: old.html } : {}),
      ...(old.inReplyTo ? { inReplyTo: old.inReplyTo } : {}),
      ...(references ? { references } : {}),
      attachments: [...kept.map((a): MailAttachment => {
        const charset = (a.headers?.get('content-type') as { params?: { charset?: string } } | undefined)?.params?.charset;
        // Without the HTML that showed it, an embedded image becomes a plain attachment.
        const embedded = !newBody && a.cid;
        return {
          filename: a.filename ?? false,
          content: a.content,
          contentType: charset ? `${a.contentType}; charset=${charset}` : a.contentType,
          contentDisposition: embedded && a.contentDisposition === 'inline' ? 'inline' : 'attachment',
          ...(embedded ? { cid: a.cid } : {})
        };
      }), ...added]
    });

    // The new version is saved. Failing now would invite a retry and a third
    // copy, so a leftover old version is reported instead.
    try {
      await this.retireDraft(params.uid);
    } catch (err) {
      warnings.push(`Saved, but the old version (UID ${params.uid}) is still in ${folder}: ${(err as Error).message}`);
    }
    return {
      ...saved,
      bcc: bcc.map(showAddress),
      attachments: [...kept.map(nameOf), ...added.map((a) => String(a.filename))],
      replacedUid: params.uid,
      ...(warnings.length > 0 ? { warnings } : {})
    };
  }

  /** The headers that thread an answer onto a message. */
  private threadingFor(src: MessageDetail): { inReplyTo?: string; references?: string } {
    const references = [...src.references, src.messageId].filter(Boolean).join(' ');
    return {
      ...(src.messageId ? { inReplyTo: src.messageId } : {}),
      ...(references ? { references } : {})
    };
  }

  private async saveDraft(
    mail: MailComposer.Options & { to: Array<string | Address>; cc: Array<string | Address>; subject: string }
  ): Promise<SavedDraft> {
    const drafts = this.assertAllowed(this.box.draftsFolder);
    const node = new MailComposer(mail as MailComposer.Options).compile();
    // A draft is where the Bcc list lives until the message is sent.
    node.keepBcc = true;
    const raw: Buffer = await new Promise((resolve, reject) => {
      node.build((err: Error | null, message: Buffer) => {
        if (err) reject(err);
        else resolve(message);
      });
    });
    const uid = await this.appendCreating(drafts, raw, ['\\Draft']);
    const show = (list: Array<string | Address>) => list.map((a) => (typeof a === 'string' ? a : showAddress(a)));
    return { folder: drafts, uid, to: show(mail.to), cc: show(mail.cc), subject: mail.subject };
  }

  // --- the IMAP half of send_draft ------------------------------------------

  /**
   * Reads a draft's full source out of the Drafts folder, read-only. Anything
   * already flagged \Deleted has been sent (or thrown away) and is refused, so
   * a retried call cannot send the same draft twice.
   */
  async loadDraft(uid: number): Promise<{ folder: string; source: Buffer; isDraft: boolean }> {
    const folder = this.assertAllowed(this.box.draftsFolder);
    return this.conn.withFolder(folder, true, async (client) => {
      const msg = await client.fetchOne(String(uid), { uid: true, flags: true, source: true }, { uid: true });
      if (!msg || !msg.source) {
        throw new MailboxError(`No draft with UID ${uid} in "${folder}" of mailbox "${this.box.id}"`);
      }
      if (msg.flags?.has('\\Deleted')) {
        throw new MailboxError(`Draft ${uid} in "${folder}" is marked deleted: it was already sent or discarded`);
      }
      return { folder, source: msg.source, isDraft: msg.flags?.has('\\Draft') ?? false };
    });
  }

  /**
   * Every address on the messages with the given Message-IDs, searched across
   * the allowed folders. This is the evidence the reply-only policy checks
   * recipients against, so it skips anything the agent could have written
   * itself: the Drafts folder, any message still flagged \Draft (a draft moved
   * elsewhere keeps the flag), and Junk/Trash, where a spammer's message must not
   * count as a conversation.
   */
  async threadParticipants(messageIds: string[]): Promise<{ messages: number; addresses: Set<string> }> {
    const addresses = new Set<string>();
    let messages = 0;
    if (messageIds.length === 0) return { messages, addresses };

    const folders = (await this.listFolders()).filter(
      (f) =>
        f.path !== this.box.draftsFolder &&
        !['\\Drafts', '\\Junk', '\\Trash'].includes(f.specialUse ?? '')
    );
    const ids = messageIds.slice(0, 20);
    const query =
      ids.length === 1
        ? { header: { 'message-id': ids[0]! } }
        : { or: ids.map((id) => ({ header: { 'message-id': id } })) };

    for (const f of folders) {
      await this.conn.withFolder(f.path, true, async (client) => {
        const uids = (await client.search(query, { uid: true })) || [];
        if (uids.length === 0) return;
        for await (const msg of client.fetch(uids, { uid: true, flags: true, envelope: true }, { uid: true })) {
          if (msg.flags?.has('\\Draft')) continue;
          messages++;
          const env = msg.envelope;
          for (const list of [env?.from, env?.sender, env?.replyTo, env?.to, env?.cc]) {
            for (const a of list ?? []) {
              if (a.address) addresses.add(a.address.toLowerCase());
            }
          }
        }
      });
    }
    return { messages, addresses };
  }

  /** Files a sent message in the Sent folder, already marked read. */
  async fileSent(raw: Buffer): Promise<{ folder: string; uid: number | undefined }> {
    const folder = this.assertAllowed(this.box.sentFolder);
    return { folder, uid: await this.appendCreating(folder, raw, ['\\Seen']) };
  }

  /**
   * Takes a draft out of Drafts once it was sent or replaced by a newer
   * version: the one place this server removes a message. UID EXPUNGE touches nothing
   * but that UID; without UIDPLUS a plain EXPUNGE would also purge anything a
   * human had flagged \Deleted, so then the draft is only flagged, which is
   * still enough for loadDraft to refuse it.
   */
  async retireDraft(uid: number): Promise<'removed' | 'flagged'> {
    const folder = this.assertAllowed(this.box.draftsFolder);
    return this.conn.withFolder(folder, false, async (client) => {
      if (client.capabilities.has('UIDPLUS')) {
        if (await client.messageDelete(String(uid), { uid: true })) return 'removed';
      }
      await client.messageFlagsAdd(String(uid), ['\\Deleted'], { uid: true });
      return 'flagged';
    });
  }

  /**
   * Sets or clears \Seen and \Flagged on a batch of messages. Takes the folder
   * lock read-write — the only place besides move that does — and reports the
   * resulting state so the caller sees what the server actually holds.
   */
  async markMessages(params: {
    folder: string;
    uids: number[];
    seen?: boolean;
    flagged?: boolean;
  }): Promise<{ folder: string; updated: Array<{ uid: number; unseen: boolean; flagged: boolean }>; notFound: number[] }> {
    if (params.seen === undefined && params.flagged === undefined) {
      throw new MailboxError('Nothing to change: pass seen and/or flagged.');
    }
    const folder = this.assertAllowed(params.folder);
    const uids = this.checkUidBatch(params.uids);

    return this.conn.withFolder(folder, false, async (client) => {
      const { found, notFound } = await this.partitionExisting(client, uids);
      if (found.length === 0) return { folder, updated: [], notFound };

      const add: string[] = [];
      const remove: string[] = [];
      for (const [value, flag] of [
        [params.seen, '\\Seen'],
        [params.flagged, '\\Flagged']
      ] as const) {
        if (value === true) add.push(flag);
        else if (value === false) remove.push(flag);
      }
      if (add.length > 0 && !(await client.messageFlagsAdd(found, add, { uid: true }))) {
        throw new MailboxError(`The server rejected adding ${add.join(' ')} in "${folder}"`);
      }
      if (remove.length > 0 && !(await client.messageFlagsRemove(found, remove, { uid: true }))) {
        throw new MailboxError(`The server rejected removing ${remove.join(' ')} in "${folder}"`);
      }

      const updated: Array<{ uid: number; unseen: boolean; flagged: boolean }> = [];
      for await (const msg of client.fetch(found, { uid: true, flags: true }, { uid: true })) {
        const flags: Set<string> = msg.flags ?? new Set();
        updated.push({ uid: msg.uid, unseen: !flags.has('\\Seen'), flagged: flags.has('\\Flagged') });
      }
      updated.sort((a, b) => a.uid - b.uid);
      return { folder, updated, notFound };
    });
  }

  /**
   * Moves messages to another folder. Both ends must be inside the allowlist,
   * and the destination must already exist — unlike drafting, a typo here
   * should fail rather than quietly mint a folder.
   */
  async moveMessages(params: {
    folder: string;
    uids: number[];
    destination: string;
  }): Promise<{
    from: string;
    to: string;
    moved: Array<{ uid: number; newUid: number | undefined }>;
    notFound: number[];
  }> {
    const from = this.assertAllowed(params.folder);
    const to = this.assertAllowed(params.destination);
    if (from === to) {
      throw new MailboxError(`Messages are already in "${from}"`);
    }
    const uids = this.checkUidBatch(params.uids);

    return this.conn.withFolder(from, false, async (client) => {
      const { found, notFound } = await this.partitionExisting(client, uids);
      if (found.length === 0) return { from, to, moved: [], notFound };

      let res;
      try {
        res = await client.messageMove(found, to, { uid: true });
      } catch (err) {
        if (this.isTryCreate(err)) {
          throw new MailboxError(`Destination folder "${to}" does not exist`);
        }
        throw err;
      }
      if (res === false) {
        throw new MailboxError(`The server rejected the move from "${from}" to "${to}"`);
      }

      // uidMap needs UIDPLUS; without it the move still happened, we just
      // cannot say what the new UIDs are.
      const moved = found.map((uid) => ({ uid, newUid: res.uidMap?.get(uid) }));
      return { from, to, moved, notFound };
    });
  }

  // --- helpers -------------------------------------------------------------

  /** The From header this mailbox writes: its address, with the display name if one is set. */
  fromHeader(): string | { name: string; address: string } {
    return this.box.name ? { name: this.box.name, address: this.box.address } : this.box.address;
  }

  /**
   * APPENDs a message, creating the folder first if the server says it is missing.
   *
   * The folder is opened read-write around the APPEND because imapflow drops
   * every flag the *selected* folder does not allow, whatever the destination.
   * After a read that is an EXAMINEd folder, which on Dovecot allows none, so
   * drafts were saved without \Draft.
   */
  private async appendCreating(folder: string, raw: Buffer, flags: string[]): Promise<number | undefined> {
    const append = () =>
      this.conn.withFolder(folder, false, (client) => client.append(folder, raw, flags, new Date()));
    let res;
    try {
      res = await append();
    } catch (err) {
      // Mailcow ships Drafts and Sent, but a renamed or localised one would
      // otherwise fail here for good.
      if (!(err as { mailboxMissing?: boolean }).mailboxMissing && !this.isTryCreate(err)) throw err;
      await this.conn.withClient((client) => client.mailboxCreate(folder));
      res = await append();
    }
    if (res === false) {
      throw new MailboxError(`The server rejected the APPEND to "${folder}"`);
    }
    return res?.uid;
  }

  /** De-duplicates and bounds a caller-supplied UID list. */
  private checkUidBatch(uids: number[]): number[] {
    const unique = [...new Set(uids)];
    if (unique.length === 0) throw new MailboxError('No UIDs given.');
    if (unique.length > this.cfg.MAX_SEARCH_RESULTS) {
      throw new MailboxError(
        `Too many messages in one call (${unique.length}); the limit is ${this.cfg.MAX_SEARCH_RESULTS}.`
      );
    }
    return unique;
  }

  /** Splits UIDs into those present in the open folder and those that are not. */
  private async partitionExisting(
    client: ImapFlow,
    uids: number[]
  ): Promise<{ found: number[]; notFound: number[] }> {
    const present = new Set<number>();
    for await (const msg of client.fetch(uids, { uid: true }, { uid: true })) {
      present.add(msg.uid);
    }
    return {
      found: uids.filter((u) => present.has(u)),
      notFound: uids.filter((u) => !present.has(u))
    };
  }

  private toSummary(folder: string, msg: any): MessageSummary {
    const flags: Set<string> = msg.flags ?? new Set();
    return {
      mailbox: this.box.id,
      uid: msg.uid,
      folder,
      messageId: msg.envelope?.messageId ?? undefined,
      date: msg.envelope?.date ? new Date(msg.envelope.date).toISOString() : undefined,
      from: addressText(msg.envelope?.from),
      to: addressText(msg.envelope?.to),
      subject: msg.envelope?.subject ?? undefined,
      unseen: !flags.has('\\Seen'),
      answered: flags.has('\\Answered'),
      flagged: flags.has('\\Flagged'),
      hasAttachments: this.detectAttachments(msg.bodyStructure),
      sizeBytes: typeof msg.size === 'number' ? msg.size : undefined
    };
  }

  private isTryCreate(err: unknown): boolean {
    const e = err as { serverResponseCode?: string; responseText?: string } | undefined;
    const text = `${e?.serverResponseCode ?? ''} ${e?.responseText ?? ''} ${
      err instanceof Error ? err.message : ''
    }`;
    return /TRYCREATE|NONEXISTENT/i.test(text);
  }

  private detectAttachments(node: any): boolean {
    if (!node) return false;
    if (node.disposition === 'attachment') return true;
    if (Array.isArray(node.childNodes)) {
      return node.childNodes.some((c: unknown) => this.detectAttachments(c));
    }
    return false;
  }

  /**
   * Picks the part to render: the first inline text/plain, else the first
   * inline text/html. Parts marked as attachments are skipped — a .txt
   * attachment is not the body — and embedded messages are left alone so an
   * attached .eml cannot masquerade as the text of the mail carrying it.
   */
  private pickTextPart(node: any): TextPart | undefined {
    const candidates: TextPart[] = [];

    const walk = (n: any): void => {
      if (!n) return;
      const type = String(n.type ?? '').toLowerCase();
      if (n.disposition === 'attachment') return;
      if (type.startsWith('message/')) return;
      if (Array.isArray(n.childNodes) && n.childNodes.length > 0) {
        for (const child of n.childNodes) walk(child);
        return;
      }
      if (type === 'text/plain' || type === 'text/html') {
        // A non-multipart message carries no part number on its root node;
        // RFC 3501 addresses that body as part 1.
        candidates.push({ part: n.part ?? '1', type });
      }
    };

    walk(node);
    return candidates.find((c) => c.type === 'text/plain') ?? candidates[0];
  }

  /**
   * Streams a single body part. imapflow's maxBytes bounds the decoded output
   * and stops the fetch loop once it is reached, so the cap is honoured on the
   * wire rather than after the fact. Transfer encoding and non-UTF-8 charsets
   * are decoded on the way through. The enclosing lock is read-only, so this
   * still does not set \Seen.
   */
  private async downloadTextPart(
    client: ImapFlow,
    uid: number,
    part: TextPart
  ): Promise<RenderedBody> {
    // Four bytes per character is the UTF-8 worst case, so nothing inside the
    // character cap can be lost to the byte cap.
    const maxBytes = this.cfg.MAX_BODY_CHARS * 4;
    const { content } = await client.download(String(uid), part.part, { uid: true, maxBytes });

    const chunks: Buffer[] = [];
    let bytes = 0;
    for await (const chunk of content) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
      chunks.push(buf);
      bytes += buf.length;
    }

    const raw = Buffer.concat(chunks).toString('utf8');
    return {
      text: part.type === 'text/html' ? this.stripHtml(raw) : raw,
      truncated: bytes >= maxBytes
    };
  }

  /**
   * Fallback for messages whose structure offers no text part to download:
   * malformed MIME, or a body described in a way the walk above does not
   * recognise. Costs a full download, which is what this class otherwise
   * avoids, but mailparser is far more forgiving than a hand walk.
   */
  private async parseWholeMessage(
    client: ImapFlow,
    uid: number,
    folder: string
  ): Promise<RenderedBody> {
    const msg = await client.fetchOne(String(uid), { uid: true, source: true }, { uid: true });
    if (!msg || !msg.source) {
      throw new MailboxError(`No message with UID ${uid} in "${folder}"`);
    }
    const parsed = await simpleParser(msg.source);
    return {
      text: parsed.text ?? this.stripHtml(parsed.html || '') ?? '',
      truncated: false,
      attachments: (parsed.attachments ?? []).map((a) => ({
        filename: a.filename,
        contentType: a.contentType,
        sizeBytes: a.size
      }))
    };
  }

  /**
   * Attachment metadata read off the structure — no attachment bytes fetched.
   * Inline parts other than the body text are listed too, marked `inline`: some
   * clients (Apple Mail) send real files that way. Inside an attached message
   * only real attachments count; the rest belongs to that message's own body.
   */
  private collectAttachments(node: any, out: AttachmentInfo[] = [], embedded = false): AttachmentInfo[] {
    if (!node) return out;
    const type = String(node.type ?? 'application/octet-stream').toLowerCase();
    const filename = node.dispositionParameters?.filename ?? node.parameters?.name;
    const attached = node.disposition === 'attachment';
    const inline =
      !attached && !embedded && !type.startsWith('multipart/') && (!/^text\/(plain|html)$/.test(type) || !!filename);
    if (attached || inline) {
      const size = typeof node.size === 'number' ? node.size : 0;
      const encoding = String(node.encoding ?? '').toLowerCase();
      out.push({
        // A non-multipart message has no part number on its root; it is part 1.
        part: node.part ?? '1',
        filename,
        contentType: type,
        // BODYSTRUCTURE reports encoded octets. base64 inflates by 4/3, and the
        // decoded size is the one a human recognises as the file size.
        sizeBytes: encoding === 'base64' ? Math.floor((size * 3) / 4) : size,
        ...(inline ? { inline: true as const } : {})
      });
    }
    for (const child of node.childNodes ?? []) {
      this.collectAttachments(child, out, embedded || type.startsWith('message/'));
    }
    return out;
  }

  /**
   * Reads References out of a raw header block, unfolding continuation lines.
   * Produces the same angle-bracketed ids mailparser did, which is the form
   * getThread searches on and createDraft writes back into a References header.
   */
  private parseReferences(headers: Buffer | undefined): string[] {
    if (!headers) return [];
    const line = headers
      .toString('utf8')
      .replace(/\r?\n[ \t]+/g, ' ')
      .split(/\r?\n/)
      .find((l) => /^references:/i.test(l));
    if (!line) return [];
    return line
      .slice(line.indexOf(':') + 1)
      .split(/\s+/)
      .map((id) => id.trim())
      .filter(Boolean)
      .map((id) => (id.startsWith('<') ? id : `<${id}`))
      .map((id) => (id.endsWith('>') ? id : `${id}>`));
  }

  private stripHtml(html: string): string {
    return html
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<br\s*\/?>/gi, '\n')
      .replace(/<\/p>/gi, '\n\n')
      .replace(/<[^>]+>/g, '')
      .replace(/&nbsp;/g, ' ')
      .replace(/&amp;/g, '&')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
  }

  private parseDate(value: string, field: string): Date {
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) {
      throw new MailboxError(`Invalid date for "${field}": ${value}`);
    }
    return d;
  }
}
