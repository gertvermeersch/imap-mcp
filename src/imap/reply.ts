export interface Address {
  name?: string;
  address: string;
}

/** The addresses of a message being replied to, as its envelope has them. */
export interface ReplySource {
  from: Address[];
  replyTo: Address[];
  to: Address[];
  cc: Address[];
}

/** Adds "Re: " unless a reply prefix (also Dutch, German or Scandinavian) is already there. */
export function replySubject(subject: string | undefined): string {
  const s = (subject ?? '').trim();
  return /^(re|antw|aw|sv)(\[\d+\])?\s*:/i.test(s) ? s : `Re: ${s}`.trim();
}

/**
 * Who a reply goes to: Reply-To, else From. Reply-all puts everyone else on the
 * original in Cc. Replying to a message this mailbox sent continues the
 * conversation with the people it was sent to, instead of writing to itself.
 */
export function replyRecipients(src: ReplySource, self: string, all: boolean): { to: Address[]; cc: Address[] } {
  const own = self.toLowerCase();
  const seen = new Set<string>();
  const take = (list: Address[]) =>
    list.filter((a) => {
      const key = a.address.toLowerCase();
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

  if (src.from.some((a) => a.address.toLowerCase() === own)) {
    const others = (list: Address[]) => list.filter((a) => a.address.toLowerCase() !== own);
    // A note to oneself has nobody else on it, and is answered to oneself.
    const to = take(others(src.to).length > 0 ? others(src.to) : src.to);
    return { to, cc: all ? take(others(src.cc)) : [] };
  }

  const to = take(src.replyTo.length > 0 ? src.replyTo : src.from);
  seen.add(own);
  return { to, cc: all ? take([...src.to, ...src.cc]) : [] };
}

/** The reply text with the original quoted below it. */
export function quoteReply(body: string, original: { from?: string; date?: string; body: string }): string {
  const when = original.date ? `On ${new Date(original.date).toUTCString().replace(/:\d\d GMT$/, ' UTC')}, ` : '';
  const quoted = original.body
    .trimEnd()
    .split(/\r?\n/)
    .map((l) => (l === '' || l.startsWith('>') ? `>${l}` : `> ${l}`))
    .join('\n');
  return `${body.trimEnd()}\n\n${when}${original.from ?? 'the sender'} wrote:\n${quoted}\n`;
}
