import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
import { CONFIG_PATH } from '../constants';
import { upath } from '../core';

export function isValidFile(uri: vscode.Uri) {
  return uri.scheme === 'file';
}

/** Whether `uri` is the extension's config file, `<workspace folder>/.vscode/sftp.json`. */
export function isConfigFile(uri: vscode.Uri) {
  const folder = vscode.workspace.getWorkspaceFolder(uri);
  return isConfigFileIn(uri, folder && folder.uri.fsPath);
}

/** Whether `uri` is `<workspaceRoot>/.vscode/sftp.json`. */
export function isConfigFileIn(uri: vscode.Uri, workspaceRoot: string | undefined) {
  return (
    typeof workspaceRoot === 'string' &&
    path.normalize(uri.fsPath) === path.join(workspaceRoot, CONFIG_PATH)
  );
}

export function fileDepth(file: string) {
  return upath.normalize(file).split('/').length;
}

/**
 * Create an empty file in the OS temp directory, `<prefix><random><postfix>`, readable
 * only by the user. It is created exclusively, so an existing file or symlink of that name
 * is never reused.
 */
export async function makeTmpFile(option: { prefix?: string; postfix?: string } = {}): Promise<string> {
  const name = `${option.prefix || 'tmp-'}${process.pid}-${crypto.randomBytes(6).toString('hex')}${option.postfix || ''}`;
  const tmpPath = path.join(os.tmpdir(), name);
  const handle = await fs.promises.open(tmpPath, 'wx', 0o600);
  await handle.close();
  return tmpPath;
}
