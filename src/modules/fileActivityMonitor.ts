import * as vscode from 'vscode';
import logger from '../logger';
import { markHandled } from './recentWrites';
import { realpathSync } from 'fs';
import app from '../app';
import StatusBarItem from '../ui/statusBarItem';
import { onDidOpenTextDocument, onDidSaveTextDocument, showConfirmMessage } from '../host';
import { readConfigsFromFile } from './config';
import {
  createFileService,
  getFileService,
  findAllFileService,
  disposeFileService,
} from './serviceManager';
import { reportError, isValidFile, isConfigFile, isInWorkspace } from '../helper';
import { CONFIG_PATH } from '../constants';
import { downloadFile, uploadFile } from '../fileHandlers';

let workspaceWatcher: vscode.Disposable;

function disposeServicesOf(workspacePath: string) {
  // One that fails to clean up must not keep a new config from loading.
  findAllFileService(service => service.workspace === workspacePath).forEach(service => {
    try {
      disposeFileService(service);
    } catch (error) {
      logger.error(error, `disposing ${service.baseDir}`);
    }
  });
}

/** (Re)load the config of a workspace folder after it was saved or created. */
async function handleConfigSave(uri: vscode.Uri) {
  const workspaceFolder = vscode.workspace.getWorkspaceFolder(uri);
  if (!workspaceFolder) {
    return;
  }

  const workspacePath = workspaceFolder.uri.fsPath;

  // Read first, then replace the services in one go, so the status bar item isn't hidden
  // and shown again while the file is read.
  let configs: any[] = [];
  let readError;
  try {
    configs = await readConfigsFromFile(uri.fsPath);
  } catch (error) {
    readError = error;
  }

  disposeServicesOf(workspacePath);
  try {
    if (readError) {
      throw readError;
    }
    configs.forEach(config => createFileService(config, workspacePath));
  } catch (error) {
    reportError(error);
  } finally {
    if (app.remoteExplorer) {
      app.remoteExplorer.refresh();
    }
  }
}

/** The config of a workspace folder was deleted: unload it. */
function handleConfigDelete(uri: vscode.Uri) {
  const workspaceFolder = vscode.workspace.getWorkspaceFolder(uri);
  if (!workspaceFolder) {
    return;
  }
  disposeServicesOf(workspaceFolder.uri.fsPath);
  if (app.remoteExplorer) {
    app.remoteExplorer.refresh();
  }
}

async function handleFileSave(uri: vscode.Uri) {
  const fileService = getFileService(uri);
  if (!fileService) {
    return;
  }

  let config;
  try {
    config = fileService.getConfig();
  } catch (error) {
    reportError(error);
    return;
  }
  if (!config.uploadOnSave) {
    return;
  }

  let fspath = uri.fsPath;
  try {
    // Use the path's canonical casing (Windows/macOS), but don't follow symlinks out of
    // the folder the service was found for.
    const realpath = realpathSync.native(fspath);
    if (realpath.toLowerCase() === fspath.toLowerCase()) {
      fspath = realpath;
    }
  } catch {
    // The file is gone again (e.g. an editor's temp file); nothing to upload.
    return;
  }

  logger.info(`[file-save] ${fspath}`);
  // The watcher (watcher.autoUpload) will see the same save; don't upload twice.
  markHandled(fspath);
  try {
    await uploadFile(vscode.Uri.file(fspath));
  } catch (error) {
    logger.error(error, `upload ${fspath}`);
    app.sftpBarItem.updateStatus(StatusBarItem.Status.error);
  }
}

async function downloadOnOpen(uri: vscode.Uri) {
  const fileService = getFileService(uri);
  if (!fileService) {
    return;
  }

  let config;
  try {
    config = fileService.getConfig();
  } catch (error) {
    reportError(error);
    return;
  }
  if (config.downloadOnOpen) {
    if (config.downloadOnOpen === 'confirm') {
      const isConfirm = await showConfirmMessage('Do you want SFTP to download this file?');
      if (!isConfirm) return;
    }

    const fspath = uri.fsPath;
    logger.info(`[file-open] ${fspath}`);
    try {
      await downloadFile(uri);
    } catch (error) {
      logger.error(error, `download ${fspath}`);
      app.sftpBarItem.updateStatus(StatusBarItem.Status.error);
    }
  }
}

function watchWorkspace({
  onDidSaveFile,
  onDidSaveSftpConfig,
}: {
  onDidSaveFile: (uri: vscode.Uri) => void;
  onDidSaveSftpConfig: (uri: vscode.Uri) => void;
}) {
  if (workspaceWatcher) {
    workspaceWatcher.dispose();
  }

  workspaceWatcher = onDidSaveTextDocument((doc: vscode.TextDocument) => {
    const uri = doc.uri;
    if (!isValidFile(uri) || !isInWorkspace(uri.fsPath)) {
      return;
    }

    // remove staled cache
    if (app.fsCache.has(uri.fsPath)) {
      app.fsCache.delete(uri.fsPath);
    }

    if (isConfigFile(uri)) {
      onDidSaveSftpConfig(uri);
      return;
    }

    onDidSaveFile(uri);
  });
}

let openWatcher: vscode.Disposable | undefined;
let configWatcher: vscode.FileSystemWatcher | undefined;

/**
 * Saves in the editor are handled by watchWorkspace. This catches a config created or
 * deleted outside the editor, e.g. by `git pull` or in a file manager.
 */
function watchConfigFiles() {
  if (configWatcher) {
    configWatcher.dispose();
  }
  configWatcher = vscode.workspace.createFileSystemWatcher(`**/${CONFIG_PATH.replace(/\\/g, '/')}`, false, true, false);
  configWatcher.onDidCreate(uri => {
    if (isConfigFile(uri)) {
      handleConfigSave(uri);
    }
  });
  configWatcher.onDidDelete(uri => {
    if (isConfigFile(uri)) {
      handleConfigDelete(uri);
    }
  });
}

function init() {
  if (openWatcher) {
    openWatcher.dispose();
  }
  openWatcher = onDidOpenTextDocument((doc: vscode.TextDocument) => {
    if (!isValidFile(doc.uri) || !isInWorkspace(doc.uri.fsPath)) {
      return;
    }

    downloadOnOpen(doc.uri);
  });

  watchWorkspace({
    onDidSaveFile: handleFileSave,
    onDidSaveSftpConfig: handleConfigSave,
  });
  watchConfigFiles();
}

function destroy() {
  if (workspaceWatcher) {
    workspaceWatcher.dispose();
  }
  if (openWatcher) {
    openWatcher.dispose();
    openWatcher = undefined;
  }
  if (configWatcher) {
    configWatcher.dispose();
    configWatcher = undefined;
  }
}

export default {
  init,
  destroy,
};
