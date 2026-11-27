import * as os from 'os';
import * as path from 'path';
import * as fs from 'fs';
import { upath } from '../core';
import { pathRelativeToWorkspace, getWorkspaceFolders } from '../host';

// from https://github.com/microsoft/vscode-eslint/blob/d97a8b5e99ad30d2ce32ffa5646447202f873413/server/src/eslintServer.ts#L816
function getFileSystemPath(fsPath: string): string {
	let result = fsPath;
	if (process.platform === 'win32' && result.length >= 2 && result[1] === ':') {
		// Node by default uses an upper case drive letter and ESLint uses
		// === to compare paths which results in the equal check failing
		// if the drive letter is lower case in th URI. Ensure upper case.
		result = result[0].toUpperCase() + result.slice(1);
	}
	if (process.platform === 'win32' || process.platform === 'darwin') {
		let realpath: string | undefined;
		try {
			realpath = fs.realpathSync.native(result);
		} catch {
			// The path doesn't exist locally (a remote-only file, or one that was just
			// deleted); there's no canonical casing to look up, so keep it as it is.
		}
		// Only use the real path if only the casing has changed.
		if (realpath !== undefined && realpath.toLowerCase() === result.toLowerCase()) {
			result = realpath;
		}
	}
	return result;
}

/**
 * Whether `child` is `parent` or inside it. A plain prefix test would also accept
 * "/srv/app2" for "/srv/app". Set `ignoreCase` for paths whose casing isn't reliable.
 */
export function isPathInside(child: string, parent: string, { ignoreCase = false, sep = path.sep } = {}) {
  const c = ignoreCase ? child.toLowerCase() : child;
  let p = ignoreCase ? parent.toLowerCase() : parent;
  if (c === p) {
    return true;
  }
  if (!p.endsWith(sep)) {
    p += sep;
  }
  return c.startsWith(p);
}

export function simplifyPath(absolutePath: string) {
  return pathRelativeToWorkspace(absolutePath);
}

// FIXME: use fs.pathResolver instead of upath
export function toRemotePath(localPath: string, localContext: string, remoteContext: string) {
  return upath.join(remoteContext, path.relative(getFileSystemPath(localContext), getFileSystemPath(localPath)));
}

// FIXME: use fs.pathResolver instead of upath
export function toLocalPath(remotePath: string, remoteContext: string, localContext: string) {
  return path.join(localContext, upath.relative(remoteContext, remotePath));
}

export function replaceHomePath(pathname: string) {
  return pathname.slice(0, 2) === '~/' ? path.join(os.homedir(), pathname.slice(2)) : pathname;
}

export function resolvePath(from: string, to: string) {
  return path.resolve(from, replaceHomePath(to));
}

export function isInWorkspace(filepath: string) {
  const workspaceFolders = getWorkspaceFolders();
  return (
    workspaceFolders &&
    workspaceFolders.some(
      // vscode can't keep filepath's stable, covert them to toLowerCase before check
      folder => isPathInside(filepath, folder.uri.fsPath, { ignoreCase: true })
    )
  );
}
