/**
 * Extracts the text of one PDF, off the main thread. PDFs come from strangers
 * by mail, so parsing runs where a pathological file can be killed (see
 * pdfText in attachment.ts) instead of blocking every other request.
 */
import { parentPort, workerData } from 'node:worker_threads';
import { extractText } from 'unpdf';

/** Far more than any caller pages through; bounds what is copied back. */
const MAX_CHARS = 2_000_000;

const { totalPages, text } = await extractText(new Uint8Array(workerData as Uint8Array), { mergePages: false });
const hasText = text.some((page) => page.trim() !== '');
const joined = hasText ? text.map((page, i) => `--- page ${i + 1} ---\n${page.trim()}`).join('\n\n') : '';
parentPort!.postMessage({ pages: totalPages, text: joined.slice(0, MAX_CHARS) });
