import * as vscode from 'vscode';
import {
  COMMAND_CANCEL_ALL_TRANSFER,
  COMMAND_CONFIG,
  COMMAND_SET_PROFILE,
  COMMAND_TOGGLE_OUTPUT,
  COMMAND_UPLOAD_CHANGEDFILES,
} from '../constants';

const ACTIONS: Array<{ label: string; command: string }> = [
  { label: '$(gear) Config', command: COMMAND_CONFIG },
  { label: '$(output) View log', command: COMMAND_TOGGLE_OUTPUT },
  { label: '$(cloud-upload) Upload Changed Files', command: COMMAND_UPLOAD_CHANGEDFILES },
  { label: '$(debug-stop) Cancel All Transfers', command: COMMAND_CANCEL_ALL_TRANSFER },
];

function link(label: string, command: string, args?: unknown[]) {
  // encodeURIComponent leaves ( and ) alone, but a ) would end the Markdown link.
  const query = args
    ? `?${encodeURIComponent(JSON.stringify(args)).replace(/\(/g, '%28').replace(/\)/g, '%29')}`
    : '';
  // Brackets in the label would end the link text.
  const text = label.replace(/[[\]\\]/g, char => `\\${char}`);
  return `[${text}](command:${command}${query})`;
}

/**
 * The hover menu of the status bar item: frequently used actions, and the profiles
 * with the active one checked. VS Code can't show a menu on click above a status bar
 * item, but a hover with command links appears right there.
 */
export function buildStatusBarMenu(profiles: string[], activeProfile: string | null): vscode.MarkdownString {
  const md = new vscode.MarkdownString('', true); // true: render $(icon) syntax
  md.isTrusted = true; // required for command: links

  md.appendMarkdown('**Actions**\n\n');
  md.appendMarkdown(ACTIONS.map(action => link(action.label, action.command)).join('  \n') + '\n\n');

  if (profiles.length > 0) {
    md.appendMarkdown('---\n\n**Profiles**\n\n');
    md.appendMarkdown(
      profiles
        .map(profile => link(`${profile === activeProfile ? '$(check)' : '$(blank)'} ${profile}`, COMMAND_SET_PROFILE, [profile]))
        .join('  \n') + '\n'
    );
  }
  return md;
}
