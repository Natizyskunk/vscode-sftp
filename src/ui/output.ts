import * as vscode from 'vscode';
import app from '../app';
import { EXTENSION_NAME } from '../constants';
import StatusBarItem from './statusBarItem';

const outputChannel = vscode.window.createOutputChannel(EXTENSION_NAME);

export function show() {
  app.sftpBarItem.updateStatus(StatusBarItem.Status.ok);
  outputChannel.show();
}

export function hide() {
  outputChannel.hide();
}

/**
 * Show the SFTP log (the status bar click). VS Code can't tell us whether the panel
 * is still open (the user may have closed it), so a real toggle got out of sync
 * and needed two clicks; the panel is hidden like any other.
 */
export function toggle() {
  show();
}

export function print(...args) {
  const msg = args
    .map(arg => {
      if (!arg) {
        return arg;
      }

      if (arg instanceof Error) {
        return arg.stack;
      } else if (!arg.toString || arg.toString() === '[object Object]') {
        return JSON.stringify(arg);
      }

      return arg;
    })
    .join(' ');

  outputChannel.appendLine(msg);
}
