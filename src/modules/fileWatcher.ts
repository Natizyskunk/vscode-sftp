import * as vscode from 'vscode';
import debounce = require('lodash.debounce');
import logger from '../logger';
import { isValidFile, fileDepth } from '../helper';
import { upload, removeRemote } from '../fileHandlers';
import { WatcherService, TransferDirection } from '../core';
import app from '../app';
import StatusBarItem from '../ui/statusBarItem';
import { getRunningTransformTasks } from './serviceManager';
import { wasHandledRecently } from './recentWrites';

const watchers: {
  [x: string]: vscode.FileSystemWatcher;
} = {};

// Keyed by path: every watcher event brings a new Uri object for the same file.
const uploadQueue = new Map<string, vscode.Uri>();
const deleteQueue = new Map<string, vscode.Uri>();

// less than 550 will not work
const ACTION_INTERVAL = 550;

function doUpload() {
  const files = Array.from(uploadQueue.values()).sort((a, b) => fileDepth(b.fsPath) - fileDepth(a.fsPath));
  uploadQueue.clear();

  const currentDownloadTasks = getRunningTransformTasks().filter(
    task => task.transferType === TransferDirection.REMOTE_TO_LOCAL
  );

  files.forEach(async uri => {
    // Still being downloaded, just downloaded, or just uploaded on save: the change
    // came from the extension itself.
    if (
      currentDownloadTasks.find(task => task.localFsPath === uri.fsPath) ||
      wasHandledRecently(uri.fsPath)
    ) {
      return;
    }

    const fspath = uri.fsPath;
    logger.info(`[watcher/updated] ${fspath}`);
    try {
      await upload(uri);
    } catch (error) {
      logger.error(error, `upload ${fspath}`);
      app.sftpBarItem.updateStatus(StatusBarItem.Status.error);
    }
  });
}

function doDelete() {
  const files = Array.from(deleteQueue.values()).sort((a, b) => fileDepth(b.fsPath) - fileDepth(a.fsPath));
  deleteQueue.clear();
  files.forEach(async uri => {
    const fspath = uri.fsPath;
    logger.info(`[watcher/removed] ${fspath}`);
    try {
      await removeRemote(uri);
    } catch (error) {
      logger.error(error, `remove ${fspath}`);
      app.sftpBarItem.updateStatus(StatusBarItem.Status.error);
    }
  });
}

// Act once the events have settled. With a leading call as well, the first event
// (often mid-write) uploaded the file at once and the following ones uploaded it
// again, sometimes concurrently with the first.
const debouncedUpload = debounce(doUpload, ACTION_INTERVAL, { leading: false, trailing: true });
const debouncedDelete = debounce(doDelete, ACTION_INTERVAL, { leading: false, trailing: true });

function uploadHandler(uri: vscode.Uri) {
  if (!isValidFile(uri)) {
    return;
  }

  uploadQueue.set(uri.fsPath, uri);
  debouncedUpload();
}

function addWatcher(id, watcher) {
  watchers[id] = watcher;
}

function getWatcher(id) {
  return watchers[id];
}

function createWatcher(
  watcherBase: string,
  watcherConfig: { files: false | string; autoUpload: boolean; autoDelete: boolean }
) {
  let watcher = getWatcher(watcherBase);
  if (watcher) {
    // clear old watcher
    watcher.dispose();
  }

  if (!watcherConfig) {
    return;
  }

  const shouldAddListener = watcherConfig.autoUpload || watcherConfig.autoDelete;
  if (!shouldAddListener) {
    return;
  }
  // `files` is the glob to watch. Without one (missing, null, false or empty) there's
  // nothing to watch; it must not reach RelativePattern, which throws.
  if (!watcherConfig.files) {
    if (watcherConfig.files === undefined) {
      logger.warn(`watcher in ${watcherBase} has autoUpload/autoDelete but no "files" pattern, so nothing is watched.`);
    }
    return;
  }

  watcher = vscode.workspace.createFileSystemWatcher(
    new vscode.RelativePattern(watcherBase, watcherConfig.files),
    false,
    false,
    false
  );
  addWatcher(watcherBase, watcher);

  if (watcherConfig.autoUpload) {
    watcher.onDidCreate(uploadHandler);
    watcher.onDidChange(uploadHandler);
  }

  if (watcherConfig.autoDelete) {
    watcher.onDidDelete(uri => {
      if (!isValidFile(uri)) {
        return;
      }

      deleteQueue.set(uri.fsPath, uri);
      debouncedDelete();
    });
  }
}

function removeWatcher(watcherBase: string) {
  const watcher = getWatcher(watcherBase);
  if (watcher) {
    watcher.dispose();
    delete watchers[watcherBase];
  }
}

const watcherService: WatcherService = {
  create: createWatcher,
  dispose: removeWatcher,
};

export default watcherService;
