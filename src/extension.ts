'use strict';
// The module 'vscode' contains the VS Code extensibility API
// Import the module and reference it with the alias vscode in your code below
import * as vscode from 'vscode';
import app from './app';
import initCommands from './initCommands';
import { reportError } from './helper';
import fileActivityMonitor from './modules/fileActivityMonitor';
import { tryLoadConfigs } from './modules/config';
import { getAllFileService, findAllFileService, createFileService, disposeFileService } from './modules/serviceManager';
import { getWorkspaceFolders, setContextValue } from './host';
import RemoteExplorer from './modules/remoteExplorer';
import { buildStatusBarMenu } from './ui/statusBarMenu';

async function setupWorkspaceFolder(dir: string) {
  try {
    const configs = await tryLoadConfigs(dir);
    configs.forEach(config => {
      createFileService(config, dir);
    });
  } catch (error) {
    // One folder with a broken config must not keep the others from loading.
    reportError(error, `loading the config of ${dir}`);
  }
}

/** All profiles of all configs, each once. */
function allProfiles(): string[] {
  const profiles = ([] as string[]).concat(...getAllFileService().map(service => service.getAvailableProfiles()));
  return Array.from(new Set(profiles));
}

function enable() {
  setContextValue('enabled', true);
  app.sftpBarItem.setTooltip(() => buildStatusBarMenu(allProfiles(), app.state.profile));
  app.sftpBarItem.show();
}

async function onWorkspaceFoldersChanged(event: vscode.WorkspaceFoldersChangeEvent) {
  event.removed.forEach(folder => {
    findAllFileService(service => service.workspace === folder.uri.fsPath).forEach(disposeFileService);
  });
  if (event.added.length > 0) {
    enable();
    await Promise.all(event.added.map(folder => setupWorkspaceFolder(folder.uri.fsPath)));
  }
  if (app.remoteExplorer) {
    app.remoteExplorer.refresh();
  }
}

// this method is called when your extension is activated
export async function activate(context: vscode.ExtensionContext) {
  try {
    initCommands(context);
  } catch (error) {
    reportError(error, 'initCommands');
  }

  const stateSubscription = app.state.subscribe(() => {
    // Show the new profile, unless a transfer message is on display right now (it
    // resets to the profile by itself). A warning/error icon in front doesn't count.
    const currentText = app.sftpBarItem.getText().replace(/^\$\([\w-]+\) /, '');
    if (currentText.startsWith('SFTP')) {
      app.sftpBarItem.reset();
    }
    if (app.remoteExplorer) {
      app.remoteExplorer.refresh();
    }
  });
  context.subscriptions.push(stateSubscription);

  // Folders can be added to or removed from the workspace at any time, and a window
  // can start without any.
  fileActivityMonitor.init();
  context.subscriptions.push(vscode.workspace.onDidChangeWorkspaceFolders(onWorkspaceFoldersChanged));

  const workspaceFolders = getWorkspaceFolders() || [];
  if (workspaceFolders.length > 0) {
    enable();
  }
  await Promise.all(workspaceFolders.map(folder => setupWorkspaceFolder(folder.uri.fsPath)));

  try {
    app.remoteExplorer = new RemoteExplorer(context);
  } catch (error) {
    reportError(error);
  }
}

export function deactivate() {
  fileActivityMonitor.destroy();
  getAllFileService().forEach(disposeFileService);
}
