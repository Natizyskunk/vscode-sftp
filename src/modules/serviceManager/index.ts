import { Uri } from 'vscode';
import * as path from 'path';
import app from '../../app';
import logger from '../../logger';
import { markHandled } from '../recentWrites';
import { simplifyPath, reportError } from '../../helper';
import { UResource, FileService, TransferTask, TransferDirection } from '../../core';
import { validateConfig } from '../config';
import watcherService from '../fileWatcher';
import { setContextValue } from '../../host';
import Trie from './trie';

const WIN_DRIVE_REGEX = /^([a-zA-Z]):/;
const isWindows = process.platform === 'win32';

const serviceManager = new Trie<FileService>(
  {},
  {
    delimiter: path.sep,
  }
);

const SECRET_KEYS = ['username', 'password', 'passphrase'];
const MASK = '******';

/** A copy of `config` for logging, with credentials masked at any depth (profiles, hop). */
export function maskConfig(config: any): any {
  if (Array.isArray(config)) {
    return config.map(maskConfig);
  }
  if (!config || typeof config !== 'object') {
    return config;
  }
  const copy = {};
  Object.keys(config).forEach(key => {
    const value = config[key];
    if (SECRET_KEYS.includes(key)) {
      copy[key] = MASK;
    } else if (key === 'interactiveAuth' && Array.isArray(value)) {
      copy[key] = value.map(() => MASK);
    } else {
      copy[key] = maskConfig(value);
    }
  });
  return copy;
}

function normalizePathForTrie(pathname) {
  if (isWindows) {
    const device = pathname.slice(0, 2);
    if (device.charAt(1) === ':') {
      // lowercase drive letter
      pathname = pathname[0].toLowerCase() + pathname.slice(1);
    }
  }

  return path.normalize(pathname);
}

export function getBasePath(context: string, workspace: string) {
  let dirpath;
  if (context) {
    if (path.isAbsolute(context)) {
      dirpath = context;
      if (isWindows) {
        const contextBeginWithDrive = context.match(WIN_DRIVE_REGEX);
        // if a windows user omit drive, we complete it with a drive letter same with the workspace one
        if (!contextBeginWithDrive) {
          const workspaceDrive = workspace.match(WIN_DRIVE_REGEX);
          if (workspaceDrive) {
            const drive = workspaceDrive[1];
            dirpath = path.join(`${drive}:`, context);
          }
        }
      }
    } else {
      // Don't use path.resolve bacause it may change the root dir of workspace!
      // Example: On window path.resove('\\a\\b\\c') will result to '<drive>:\\a\\b\\c'
      // We know workspace must be a absolute path and context is a relative path to workspace,
      // so path.join will suit our requirements.
      dirpath = path.join(workspace, context);
    }
  } else {
    dirpath = workspace;
  }

  return normalizePathForTrie(dirpath);
}

export function createFileService(config: any, workspace: string) {
  if (config.defaultProfile) {
    app.state.profile = config.defaultProfile;
  }

  const normalizedBasePath = getBasePath(config.context, workspace);
  const existing = getAllFileService().find(s => s.baseDir === normalizedBasePath);
  if (existing) {
    // Only one service can own a folder; replacing it silently would leak the old one.
    reportError(
      new Error(
        `Two configs use the same context ("${config.context || '.'}") in ${workspace}. Only the last one is used.`
      )
    );
    disposeFileService(existing);
  }
  const service = new FileService(normalizedBasePath, workspace, config);

  logger.info(`config at ${normalizedBasePath}`, maskConfig(config));

  serviceManager.add(normalizedBasePath, service);
  service.name = config.name;
  service.setConfigValidator(validateConfig);
  // The status bar menu lists the profiles of all services.
  app.sftpBarItem.refreshTooltip();
  updateEnabled();
  service.setWatcherService(watcherService);
  service.beforeTransfer(task => {
    const { localFsPath, transferType } = task;
    app.sftpBarItem.showMsg(
      `${transferType} ${path.basename(localFsPath)}`,
      simplifyPath(localFsPath)
    );
  });
  service.afterTransfer((error, task) => {
    const { localFsPath, transferType } = task;
    const filename = path.basename(localFsPath);
    const filepath = simplifyPath(localFsPath);
    if (task.isCancelled()) {
      logger.info(`cancel transfer ${localFsPath}`);
      app.sftpBarItem.showMsg(`cancelled ${filename}`, filepath, 2000 * 2);
    } else if (error) {
      // if ((error as any).reported !== true) {
      reportError(error, `when ${transferType} ${localFsPath}`);
      // }
      app.sftpBarItem.showMsg(`failed ${filename}`, filepath, 2000 * 2);
    } else {
      logger.info(`${transferType} ${localFsPath}`);
      app.sftpBarItem.showMsg(`done ${filename}`, filepath, 2000 * 2);
      if (transferType === TransferDirection.REMOTE_TO_LOCAL) {
        // The watcher will see this write; it must not upload the file back.
        markHandled(localFsPath);
      }
    }
  });

  return service;
}

export function getFileService(uri: Uri): FileService {
  let fileService;
  if (UResource.isRemote(uri)) {
    const remoteRoot = app.remoteExplorer && app.remoteExplorer.findRoot(uri);
    if (remoteRoot) {
      fileService = remoteRoot.explorerContext.fileService;
    }
  } else {
    fileService = serviceManager.findPrefix(normalizePathForTrie(uri.fsPath));
  }

  return fileService;
}

export function disposeFileService(fileService: FileService) {
  serviceManager.remove(fileService.baseDir);
  fileService.dispose();
  app.sftpBarItem.refreshTooltip();
  updateEnabled();
}

/**
 * The status bar item, the Remote Explorer and the SFTP menu items (`sftp.enabled`) are
 * shown only while at least one config is loaded. The extension is active in every
 * window (onStartupFinished), also in folders that don't use it.
 */
function updateEnabled() {
  const enabled = getAllFileService().length > 0;
  setContextValue('enabled', enabled);
  if (enabled) {
    app.sftpBarItem.show();
  } else {
    app.sftpBarItem.hide();
  }
}

export function findAllFileService(predictor: (x: FileService) => boolean): FileService[] {
  if (serviceManager === undefined) {
    return [];
  }

  return getAllFileService().filter(predictor);
}

export function getAllFileService(): FileService[] {
  if (serviceManager === undefined) {
    return [];
  }

  return serviceManager.getAllValues();
}

export function getRunningTransformTasks(): TransferTask[] {
  return getAllFileService().reduce<TransferTask[]>((acc, fileService) => {
    return acc.concat(fileService.getPendingTransferTasks());
  }, []);
}
