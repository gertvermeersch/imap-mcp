import { Worker } from 'node:worker_threads';

/** Something Claude can read: text (possibly extracted), or an image as is. */
export type ReadableAttachment =
  | { kind: 'text'; text: string; pages?: number }
  | { kind: 'image'; mimeType: string };

/** Thrown for a file that arrived fine but has no readable form here. */
export class UnreadableAttachment extends Error {}

/** Base64 inflates by 4/3, and clients commonly refuse images over 5 MB encoded. */
const MAX_IMAGE_BYTES = 3_750_000;
const PDF_TIMEOUT_MS = 20_000;
const PDF_MAX_HEAP_MB = 256;

const TEXT_TYPES = /^(text\/.*|message\/rfc822|application\/(json|xml|yaml|x-yaml|csv|sql|javascript|.*\+(json|xml)))$/;
const TEXT_EXTENSIONS = /\.(txt|csv|tsv|json|xml|ya?ml|md|log|ics|vcf|eml|html?|svg|sql|ini|conf)$/i;

/** The image types vision models accept, recognised by content: a declared type is only a claim. */
function imageType(b: Buffer): string | undefined {
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (/^GIF8[79]a$/.test(b.toString('latin1', 0, 6))) return 'image/gif';
  if (b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
  return undefined;
}

function decodeText(bytes: Buffer, charset: string | undefined): string {
  // A byte order mark says more than the header does.
  const bom =
    bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : undefined;
  try {
    return new TextDecoder(bom ?? charset ?? 'utf-8').decode(bytes);
  } catch {
    return new TextDecoder().decode(bytes); // a charset label nobody knows
  }
}

function pdfText(bytes: Buffer): Promise<{ pages: number; text: string }> {
  return new Promise((resolve, reject) => {
    // Under `tsx watch` there is no compiled .js next to this file.
    const dev = import.meta.url.endsWith('.ts');
    const file = dev ? './pdf-worker.ts' : './pdf-worker.js';
    const worker = new Worker(new URL(file, import.meta.url), {
      workerData: new Uint8Array(bytes),
      // The parser has no use for the mailbox passwords; tsx does need TEMP.
      env: dev ? process.env : {},
      resourceLimits: { maxOldGenerationSizeMb: PDF_MAX_HEAP_MB }
    });
    const timer = setTimeout(() => {
      reject(new UnreadableAttachment(`Reading this PDF took longer than ${PDF_TIMEOUT_MS / 1000} seconds, so it was stopped`));
      void worker.terminate();
    }, PDF_TIMEOUT_MS);
    worker.once('message', (m) => {
      clearTimeout(timer);
      resolve(m);
      void worker.terminate();
    });
    worker.once('error', (err) => {
      clearTimeout(timer);
      reject(new UnreadableAttachment(`This PDF could not be read (damaged or password-protected?): ${err.message}`));
    });
    worker.once('exit', () => {
      clearTimeout(timer);
      reject(new UnreadableAttachment('This PDF could not be read')); // no-op once settled
    });
  });
}

/**
 * Turns attachment bytes into something a model can read, or throws
 * UnreadableAttachment saying why not.
 */
export async function readAttachment(
  bytes: Buffer,
  meta: { filename?: string; contentType: string; charset?: string }
): Promise<ReadableAttachment> {
  const image = imageType(bytes);
  if (image) {
    if (bytes.length > MAX_IMAGE_BYTES) {
      throw new UnreadableAttachment(
        `This image is ${bytes.length} bytes; images over ${MAX_IMAGE_BYTES} bytes cannot be shown`
      );
    }
    return { kind: 'image', mimeType: image };
  }

  // The header may legally sit anywhere in the first kilobyte.
  if (bytes.subarray(0, 1024).includes('%PDF-')) {
    const { pages, text } = await pdfText(bytes);
    if (!text) {
      throw new UnreadableAttachment(`This PDF has ${pages} page(s) but no text in it; it is probably a scan`);
    }
    return { kind: 'text', text, pages };
  }

  if (TEXT_TYPES.test(meta.contentType.toLowerCase()) || TEXT_EXTENSIONS.test(meta.filename ?? '')) {
    const text = decodeText(bytes, meta.charset);
    if (!text.includes('\0')) return { kind: 'text', text };
  }

  throw new UnreadableAttachment(
    `Files of type ${meta.contentType} cannot be read here; only text files, PDFs with text and PNG, JPEG, GIF or WebP images can`
  );
}
