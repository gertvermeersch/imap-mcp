/**
 * Saved drafts and sent copies must keep their flags after a read. Dovecot
 * allows no flags on a folder opened read-only, and imapflow filters APPEND
 * flags by whichever folder is open. GreenMail does not behave that way, so this
 * runs against a minimal fake server.
 *
 * Usage: node test/append-flags.mjs   (expects a built dist/, no Docker)
 */
import { createServer } from 'node:net';
import { ImapConnection } from '../dist/imap/client.js';
import { Mailbox } from '../dist/imap/mailbox.js';

const appends = [];
const folders = new Set(['INBOX', 'Drafts']);

const server = createServer((socket) => {
  let buf = '';
  let literal = 0;
  let tag;
  const out = (line) => socket.write(`${line}\r\n`);
  socket.on('error', () => {});
  socket.on('data', (data) => {
    buf += data.toString('latin1');
    for (;;) {
      if (literal > 0) {
        if (buf.length < literal + 2) return;
        buf = buf.slice(literal + 2);
        literal = 0;
        out(`${tag} OK APPEND done`);
        continue;
      }
      const end = buf.indexOf('\r\n');
      if (end < 0) return;
      const line = buf.slice(0, end);
      buf = buf.slice(end + 2);
      const [t, command = '', ...rest] = line.split(' ');
      tag = t;
      const args = rest.join(' ');
      const name = (args.match(/"([^"]*)"|[^\s()]+/g) ?? [])[0]?.replace(/"/g, '');
      switch (command.toUpperCase()) {
        case 'LOGIN':
        case 'AUTHENTICATE':
          out(`${tag} OK [CAPABILITY IMAP4rev1] logged in`);
          break;
        case 'CAPABILITY':
          out('* CAPABILITY IMAP4rev1 AUTH=PLAIN');
          out(`${tag} OK done`);
          break;
        case 'LIST': {
          const wanted = (args.match(/"[^"]*"|\S+/g) ?? []).map((a) => a.replace(/"/g, ''))[1];
          for (const f of folders) if (wanted === '*' || wanted === f) out(`* LIST () "/" "${f}"`);
          out(`${tag} OK done`);
          break;
        }
        case 'SELECT':
        case 'EXAMINE': {
          if (!folders.has(name)) {
            out(`${tag} NO no such mailbox`);
            break;
          }
          const writable = command.toUpperCase() === 'SELECT';
          out('* 0 EXISTS');
          out(`* OK [PERMANENTFLAGS (${writable ? '\\Seen \\Draft \\Deleted \\*' : ''})] flags`);
          out('* OK [UIDVALIDITY 1] ok');
          out(`${tag} OK [${writable ? 'READ-WRITE' : 'READ-ONLY'}] done`);
          break;
        }
        case 'CREATE':
          folders.add(name);
          out(`${tag} OK created`);
          break;
        case 'APPEND': {
          if (!folders.has(name)) {
            out(`${tag} NO [TRYCREATE] no such mailbox`);
            break;
          }
          appends.push({ folder: name, flags: /\(([^)]*)\)/.exec(args)?.[1] ?? '' });
          literal = Number(/\{(\d+)\+?\}$/.exec(args)[1]);
          out('+ go ahead');
          break;
        }
        default:
          out(`${tag} OK done`);
      }
    }
  });
  out('* OK ready');
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));

const imap = {
  host: '127.0.0.1', port: server.address().port, secure: false,
  tlsRejectUnauthorized: false, user: 'me', password: 'x'
};
const box = {
  id: 'me', address: 'me@k.test', imap, draftsFolder: 'Drafts', sentFolder: 'Sent',
  allowedFolders: [], capabilities: ['read', 'draft']
};
const conn = new ImapConnection(imap);
const mailbox = new Mailbox({ mailboxes: [box] }, box, conn);
const draft = () => mailbox.createDraft({ to: ['a@k.test'], subject: 's', body: 'b' });
const read = (folder) => conn.withFolder(folder, true, async () => {});

let failed = 0;
const check = (label, ok) => {
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${label}`);
  if (!ok) failed++;
};
try {
  await read('INBOX');
  await draft();
  check('a draft saved after reading another folder is flagged', appends.at(-1).flags === '\\Draft');
  await read('Drafts');
  await draft();
  check('...and after reading Drafts itself', appends.at(-1).flags === '\\Draft');
  await read('INBOX');
  await mailbox.fileSent(Buffer.from('Subject: s\r\n\r\nb\r\n'));
  check('a missing Sent folder is created and the copy is marked read',
    appends.at(-1).folder === 'Sent' && appends.at(-1).flags === '\\Seen');
} finally {
  await conn.close();
  server.close();
}
process.exit(failed ? 1 : 0);
