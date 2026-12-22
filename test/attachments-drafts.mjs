/**
 * get_attachment, reply_to_message, update_draft and attach_to_draft against a throwaway
 * GreenMail server, called through the MCP server over an in-memory transport
 * (OAuth and HTTP are test/smoke.mjs's job). Uses its own container and ports,
 * so it can run at the same time as the smoke test.
 *
 * Usage: node test/attachments-drafts.mjs   (expects a built dist/ and Docker,
 * or GREENMAIL_JAR pointing at a standalone jar)
 */
import { spawn, spawnSync } from 'node:child_process';
import { connect } from 'node:net';
import { ImapFlow } from 'imapflow';
import { simpleParser } from 'mailparser';
import MailComposer from 'nodemailer/lib/mail-composer/index.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ImapConnection } from '../dist/imap/client.js';
import { Mailbox } from '../dist/imap/mailbox.js';
import { buildMcpServer } from '../dist/mcp/server.js';

const JAR = process.env.GREENMAIL_JAR;
const CONTAINER = 'imap-mcp-drafts-greenmail';
const IMAP_PORT = 3943;
const ME = 'me@example.test';
const PASS = 'imap-secret';

let passed = 0;
const failures = [];
function check(name, ok, detail) {
  if (ok) passed++;
  else failures.push(name);
  console.log(`  ${ok ? '✓' : '✗'} ${name}${ok || detail === undefined ? '' : ` — ${JSON.stringify(detail)}`}`);
}

/** A one-page PDF; without text it stands in for a scan. */
function makePdf(text) {
  const stream = text ? `BT /F1 24 Tf 72 700 Td (${text}) Tj ET` : '0 0 100 100 re f';
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'
  ];
  let out = '%PDF-1.4\n';
  const offsets = objects.map((o, i) => {
    const at = out.length;
    out += `${i + 1} 0 obj\n${o}\nendobj\n`;
    return at;
  });
  const xref = out.length;
  out += `xref\n0 6\n0000000000 65535 f \n${offsets.map((n) => `${String(n).padStart(10, '0')} 00000 n \n`).join('')}`;
  return Buffer.from(`${out}trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`, 'latin1');
}
const PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  'base64'
);
const build = (mail) => {
  const node = new MailComposer(mail).compile();
  node.keepBcc = true;
  return node.build();
};

let greenmail;
let imap;
let conn;
try {
  const opts = ['-Dgreenmail.setup.test.imap', `-Dgreenmail.users=${ME}:${PASS}`];
  if (JAR) {
    greenmail = spawn('java', [...opts, `-Dgreenmail.imap.port=${IMAP_PORT}`, '-jar', JAR], { stdio: 'ignore' });
  } else {
    spawnSync('docker', ['rm', '-f', CONTAINER], { stdio: 'ignore' });
    greenmail = spawn(
      'docker',
      ['run', '--rm', '--name', CONTAINER, '-e', `GREENMAIL_OPTS=${opts.join(' ')} -Dgreenmail.hostname=0.0.0.0`,
        '-p', `127.0.0.1:${IMAP_PORT}:3143`, 'greenmail/standalone:2.1.13'],
      { stdio: 'ignore' }
    );
  }
  const greeting = () =>
    new Promise((resolve) => {
      const s = connect(IMAP_PORT, '127.0.0.1');
      s.setTimeout(2000, () => s.destroy());
      s.on('data', (d) => { resolve(d.toString().startsWith('* OK')); s.destroy(); });
      s.on('error', () => {});
      s.on('close', () => resolve(false));
    });
  const deadline = Date.now() + 45000;
  while (!(await greeting())) {
    if (Date.now() > deadline) throw new Error('GreenMail did not come up');
    await new Promise((r) => setTimeout(r, 300));
  }

  const server = { host: '127.0.0.1', port: IMAP_PORT, secure: false, tlsRejectUnauthorized: false };
  imap = new ImapFlow({ ...server, auth: { user: ME, pass: PASS }, logger: false });
  await imap.connect();
  await imap.mailboxCreate('Drafts');
  const put = async (folder, raw, flags = []) => (await imap.append(folder, raw, flags)).uid;
  const parsedAt = async (folder, uid) => {
    const lock = await imap.getMailboxLock(folder);
    try {
      const m = await imap.fetchOne(String(uid), { source: true, flags: true }, { uid: true });
      return m && { ...(await simpleParser(m.source, { skipImageLinks: true })), flags: m.flags };
    } finally {
      lock.release();
    }
  };

  const box = {
    id: 'me', address: ME, name: 'Me', imap: { ...server, user: ME, password: PASS },
    draftsFolder: 'Drafts', sentFolder: 'Sent', allowedFolders: [], capabilities: ['read', 'draft', 'attach']
  };
  const cfg = { MAX_SEARCH_RESULTS: 50, MAX_BODY_CHARS: 1000, MAX_ATTACHMENT_BYTES: 50_000, mailboxes: [box] };
  conn = new ImapConnection(box.imap);
  const mcp = buildMcpServer(
    cfg, { id: 'op', mailboxes: [{ id: 'me', capabilities: box.capabilities }] },
    new Map([['me', new Mailbox(cfg, box, conn)]]), undefined
  );
  let scopes = ['mail:read:me', 'mail:draft:me', 'mail:attach:me'];
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const send = clientSide.send.bind(clientSide);
  clientSide.send = (m, o) => send(m, { ...o, authInfo: { scopes } });
  await mcp.connect(serverSide);
  const client = new Client({ name: 'test', version: '1' });
  await client.connect(clientSide);
  const call = async (name, args) => {
    const r = await client.callTool({ name, arguments: args });
    const text = r.content[0].text;
    return r.isError ? { error: text } : { ...JSON.parse(text), image: r.content[1] };
  };

  console.log('\nget_attachment');
  const mail = await put('INBOX', await build({
    from: 'Ilse <ilse@k.test>', to: [ME, 'bob@k.test'], cc: '"Peeters, An" <an@k.test>', subject: 'Offerte',
    messageId: '<root@k.test>', text: `Akkoord? ${'lang '.repeat(40)}é`,
    attachments: [
      { filename: 'offerte.pdf', content: makePdf('Totaal 8500 EUR') },
      { filename: 'foto.dat', content: PNG, contentType: 'application/octet-stream' },
      { filename: 'latin.csv', content: Buffer.from('caf\xe9;1', 'latin1'), contentType: 'text/csv; charset=iso-8859-1' },
      { filename: 'lang.txt', content: 'x'.repeat(1000) + 'y'.repeat(500) },
      { filename: 'scan.pdf', content: makePdf('') },
      { filename: 'stuk.pdf', content: Buffer.from('%PDF-1.4 garbage') },
      { filename: 'a.zip', content: Buffer.from('PK\x03\x04') },
      { filename: 'groot.bin', content: Buffer.alloc(60_000, 1) },
      { filename: 'net-te-groot.txt', content: 'z'.repeat(50_500) }
    ]
  }));
  const msg = await call('get_message', { uid: mail });
  check('get_message lists part numbers', msg.attachments?.length === 9 && msg.attachments.every((a) => a.part), msg);
  const get = (filename, extra) =>
    call('get_attachment', { uid: mail, part: msg.attachments.find((a) => a.filename === filename).part, ...extra });
  const started = Date.now();
  const pdf = await get('offerte.pdf');
  check('a PDF comes back as text', pdf.text?.includes('Totaal 8500 EUR') && pdf.pages === 1, pdf);
  console.log(`    (PDF took ${Date.now() - started} ms)`);
  const png = await get('foto.dat');
  check('an image is recognised by content and returned intact',
    png.image?.mimeType === 'image/png' && png.image.data === PNG.toString('base64'), png);
  check('text is decoded from its charset', (await get('latin.csv')).text === 'café;1', await get('latin.csv'));
  const first = await get('lang.txt');
  const rest = await get('lang.txt', { offset: first.next_offset });
  check('long text is paged', first.text === 'x'.repeat(1000) && rest.text === 'y'.repeat(500) && !rest.next_offset, first);
  check('a PDF without text is called a scan', (await get('scan.pdf')).error?.includes('scan'), await get('scan.pdf'));
  check('a damaged PDF fails cleanly', (await get('stuk.pdf')).error?.includes('could not be read'), await get('stuk.pdf'));
  check('an unsupported type is refused', (await get('a.zip')).error?.includes('cannot be read'));
  check('a large file is refused before download', (await get('groot.bin')).error?.includes('limit'));
  check('the cap also holds on the actual bytes', (await get('net-te-groot.txt')).error?.includes('over 50000'),
    (await get('net-te-groot.txt')).error);
  check('a part that is not an attachment is refused',
    (await call('get_attachment', { uid: mail, part: '1' })).error?.includes('no attachment'));
  const bare = await put('INBOX', await build({ from: 'a@k.test', to: ME, raw: undefined, subject: 'pdf only',
    attachments: [{ filename: 'solo.pdf', content: makePdf('Solo') }] }));
  const bareMsg = await call('get_message', { uid: bare });
  const solo = await call('get_attachment', { uid: bare, part: bareMsg.attachments?.[0]?.part ?? '?' });
  check('a mail that is only a file works', solo.text?.includes('Solo'), [bareMsg, solo]);
  check('reading left the mail unread', !(await parsedAt('INBOX', mail)).flags.has('\\Seen'));

  console.log('\nreply_to_message');
  const reply = await call('reply_to_message', { uid: mail, body: 'Akkoord.' });
  const r = await parsedAt('Drafts', reply.uid);
  check('it goes to the sender, as a draft', r?.to.text.includes('ilse@k.test') && !r.cc && r.flags.has('\\Draft'), reply);
  check('subject and threading are filled in',
    r?.subject === 'Re: Offerte' && r.inReplyTo === '<root@k.test>' && r.references === '<root@k.test>');
  check('the original is quoted, long lines intact',
    r?.text.startsWith('Akkoord.\n\nOn ') && r.text.includes(`\n> Akkoord? ${'lang '.repeat(40)}é`), r?.text);
  const all = await call('reply_to_message', { uid: mail, body: 'Ok', reply_all: true, quote: false });
  const ra = await parsedAt('Drafts', all.uid);
  check('reply_all copies the others, names with commas included',
    JSON.stringify(ra?.cc.value.map((a) => a.address)) === '["bob@k.test","an@k.test"]' && ra.cc.value[1].name === 'Peeters, An',
    ra?.cc);
  check('quote: false leaves the original out', ra?.text.trim() === 'Ok', ra?.text);

  console.log('\nupdate_draft');
  const v2 = await call('update_draft', { uid: reply.uid, body: 'Toch niet.' });
  const p2 = await parsedAt('Drafts', v2.uid);
  check('the text changes; recipients, subject and threading stay',
    p2?.text.trim() === 'Toch niet.' && p2.to.text === r.to.text && p2.subject === r.subject &&
      p2.references === r.references && p2.flags.has('\\Draft'), v2);
  check('the old version is gone', !(await parsedAt('Drafts', reply.uid)) && v2.replacedUid === reply.uid);
  check('...and cannot be updated again', !!(await call('update_draft', { uid: reply.uid, body: 'x' })).error);

  const human = await put('Drafts', await build({
    from: ME, to: '"Peeters, An" <an@k.test>', cc: 'bob@k.test', bcc: 'baas@k.test', subject: 'Verslag',
    html: '<p>Zie <b>foto</b> <img src="cid:pic@x"></p>', text: 'Zie foto',
    attachments: [{ filename: 'pic.png', content: PNG, cid: 'pic@x' }, { filename: 'v.pdf', content: makePdf('V') }]
  }), ['\\Draft']);
  const h2 = await call('update_draft', { uid: human, subject: 'Verslag v2', cc: [] });
  const ph = await parsedAt('Drafts', h2.uid);
  check('a subject change keeps HTML, embedded image, attachment and Bcc',
    ph?.subject === 'Verslag v2' && ph.html.includes('cid:pic@x') && ph.text.trim() === 'Zie foto' &&
      ph.attachments.length === 2 && ph.attachments.some((a) => a.cid === 'pic@x' && a.content.equals(PNG)) &&
      ph.attachments.some((a) => a.filename === 'v.pdf' && a.content.equals(makePdf('V'))) &&
      ph.bcc?.text.includes('baas@k.test') && ph.to.value[0].name === 'Peeters, An' && !h2.warnings, [h2, ph?.html]);
  check('cc: [] clears Cc', ph && !ph.cc);
  const h3 = await call('update_draft', { uid: h2.uid, body: 'Kort.' });
  const p3 = await parsedAt('Drafts', h3.uid);
  check('new text replaces HTML with a warning and keeps the files',
    !p3?.html && p3?.attachments.length === 2 && h3.warnings?.[0].includes('plain text'), h3);

  const filed = await put('Drafts', await build({ from: 'x@k.test', to: ME, subject: 'real', text: 'mail' }));
  check('real mail filed in Drafts is not replaced',
    (await call('update_draft', { uid: filed, body: 'x' })).error?.includes('not flagged') && !!(await parsedAt('Drafts', filed)));
  const embedded = await put('Drafts', [
    `From: ${ME}`, 'To: a@k.test', 'Subject: fwd', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary=b', '',
    '--b', 'Content-Type: text/plain', '', 'zie onder', '--b', 'Content-Type: message/rfc822', '',
    'From: z@k.test', 'Subject: inner', '', 'binnen', '--b--', ''
  ].join('\r\n'), ['\\Draft']);
  const emb = await call('update_draft', { uid: embedded, subject: 'x' });
  const embAfter = emb.uid && (await parsedAt('Drafts', emb.uid));
  check('an embedded message is refused or kept, never merged',
    emb.error?.includes('embedded') || embAfter?.attachments.some((a) => a.contentType === 'message/rfc822'), emb);
  check('an empty change is an error', !!(await call('update_draft', { uid: h3.uid })).error);

  console.log('\nattach_to_draft');
  const fwd = await call('create_draft', { to: ['bob@k.test'], subject: 'Fwd: Offerte', body: 'Zie bijlage.' });
  const partOf = (name) => msg.attachments.find((a) => a.filename === name).part;
  const at = await call('attach_to_draft', { uid: fwd.uid, files: [
    { from_uid: mail, part: partOf('offerte.pdf') },
    { from_uid: mail, part: partOf('latin.csv'), filename: 'prijzen.csv' },
    { filename: '../map/notitie.txt', text: 'Één regel' },
    { filename: 'pixel.png', content_base64: PNG.toString('base64') }
  ] });
  const pa = await parsedAt('Drafts', at.uid);
  const file = (p, name) => p?.attachments.find((a) => a.filename === name);
  check('files from a message arrive byte for byte',
    file(pa, 'offerte.pdf')?.content.equals(makePdf('Totaal 8500 EUR')) &&
      file(pa, 'prijzen.csv')?.content.equals(Buffer.from('caf\xe9;1', 'latin1')), at);
  check('text and base64 files arrive, without a path in the name',
    file(pa, 'notitie.txt')?.content.toString() === 'Één regel' && file(pa, 'pixel.png')?.content.equals(PNG) &&
      file(pa, 'pixel.png').contentType === 'image/png', pa?.attachments.map((a) => a.filename));
  check('the draft itself is unchanged and replaced',
    pa?.text.trim() === 'Zie bijlage.' && pa.subject === 'Fwd: Offerte' && pa.flags.has('\\Draft') &&
      !(await parsedAt('Drafts', fwd.uid)) && at.attachments?.length === 4, at);
  const atMsg = await call('get_message', { folder: 'Drafts', uid: at.uid });
  const csvPart = atMsg.attachments?.find((a) => a.filename === 'prijzen.csv')?.part ?? '?';
  check('the copied file keeps its charset',
    (await call('get_attachment', { folder: 'Drafts', uid: at.uid, part: csvPart })).text === 'café;1');

  const off = await call('update_draft', { uid: at.uid, remove_attachments: ['notitie.txt', 'pixel.png'] });
  check('update_draft takes files off',
    JSON.stringify(off.attachments) === '["offerte.pdf","prijzen.csv"]' && (await parsedAt('Drafts', off.uid))?.attachments.length === 2, off);
  const gone = await call('update_draft', { uid: off.uid, remove_attachments: ['nope.txt'] });
  check('an unknown name is an error that lists what is there', gone.error?.includes('offerte.pdf'), gone);

  const outer = await put('INBOX', [
    'From: a@k.test', `To: ${ME}`, 'Subject: fwd', 'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary=b', '',
    '--b', 'Content-Type: text/plain', '', 'zie', '--b', 'Content-Type: message/rfc822', '',
    'From: z@k.test', 'Subject: inner', '', 'binnen', '--b--', ''
  ].join('\r\n'));
  const emlPart = (await call('get_message', { uid: outer })).attachments?.[0]?.part ?? '?';
  const eml = await call('attach_to_draft', { uid: off.uid, files: [{ from_uid: outer, part: emlPart }] });
  const eml2 = await call('update_draft', { uid: eml.uid, subject: 'Nog eens' });
  const pe = await parsedAt('Drafts', eml2.uid);
  check('an attached email survives attaching and a later edit',
    pe?.attachments.length === 3 && pe.attachments.some((a) => a.content.toString().includes('binnen')) &&
      pe.text.trim() === 'Zie bijlage.', [eml, eml2]);

  const bad = async (files) => (await call('attach_to_draft', { uid: eml2.uid, files })).error ?? '';
  const [two, noPart, noName, notB64, big] = [
    await bad([{ filename: 'a.txt', text: 'x', from_uid: mail, part: '2' }]), await bad([{ from_uid: mail }]),
    await bad([{ text: 'x' }]), await bad([{ filename: 'a.bin', content_base64: 'not base64!' }]),
    await bad([{ filename: 'a.txt', text: 'x'.repeat(50_001) }])
  ];
  check('ambiguous, incomplete, corrupt and oversized files are refused',
    two.includes('exactly one') && noPart.includes('needs part') && noName.includes('needs a filename') &&
      notB64.includes('not valid base64') && big.includes('limit'), [two, noPart, noName, notB64, big]);
  check('...and leave the draft alone', (await parsedAt('Drafts', eml2.uid))?.attachments.length === 3);
  check('real mail filed in Drafts gets no attachments',
    (await call('attach_to_draft', { uid: filed, files: [{ filename: 'a.txt', text: 'x' }] })).error?.includes('not flagged'));

  const attachOne = { uid: eml2.uid, files: [{ filename: 'a.txt', text: 'x' }] };
  scopes = ['mail:read:me', 'mail:draft:me'];
  check('attaching needs its own scope', (await call('attach_to_draft', attachOne)).error?.includes('mail:attach:me'));
  scopes = ['mail:read:me', 'mail:attach:me'];
  check('...and the draft scope', (await call('attach_to_draft', attachOne)).error?.includes('mail:draft:me'));

  scopes = ['mail:read:me'];
  check('without the draft scope both writes are refused',
    (await call('reply_to_message', { uid: mail, body: 'x' })).error?.includes('mail:draft:me') &&
      (await call('update_draft', { uid: h3.uid, body: 'x' })).error?.includes('mail:draft:me'));
  scopes = ['mail:draft:me'];
  check('without the read scope get_attachment is refused', (await get('offerte.pdf')).error?.includes('mail:read:me'));
} catch (err) {
  failures.push(`harness error: ${err.message}`);
  console.error(err);
} finally {
  await conn?.close();
  await imap?.logout().catch(() => {});
  greenmail?.kill('SIGTERM');
  if (!JAR) spawnSync('docker', ['rm', '-f', CONTAINER], { stdio: 'ignore' });
}

console.log(`\n${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  - ${f}`);
process.exit(failures.length > 0 ? 1 : 0);
