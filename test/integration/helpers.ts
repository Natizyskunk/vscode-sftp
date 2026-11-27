import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { Readable } from 'stream';

export function tempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `vscode-sftp-${prefix}-`));
}

export function readAll(stream: Readable): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    stream.on('data', chunk => chunks.push(Buffer.from(chunk)));
    stream.on('end', () => resolve(Buffer.concat(chunks).toString()));
    stream.on('error', reject);
  });
}

export const fromString = (text: string) => Readable.from([Buffer.from(text)]);

/** The permission bits of a local file, e.g. 0o644. */
export function permissions(file: string): number {
  return fs.statSync(file).mode & 0o777; // eslint-disable-line no-bitwise
}
