import * as path from 'path';
import * as tmp from 'tmp';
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

export function makeTmpFile(option): Promise<string> {
  return new Promise((resolve, reject) => {
    tmp.file({ ...option, discardDescriptor: true }, (err, tmpPath) => {
      if (err) reject(err);

      resolve(tmpPath);
    });
  });
}
