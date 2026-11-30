import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import * as v from '../helper/validate';
import { CONFIG_PATH } from '../constants';
import { reportError } from '../helper';
import { showTextDocument } from '../host';

// Mirrors the joi schema this replaced. Non-integer numbers may exceed 2^53, as with joi 10.
const configScheme = v.object({
  name: v.string(),
  context: v.string(),
  protocol: v.oneOf('sftp', 'ftp', 'local'),
  host: v.required(v.string()),
  port: v.number({ integer: true }),
  connectTimeout: v.number({ integer: true }),
  username: v.required(v.string()),
  password: v.string(null),
  agent: v.string(null),
  privateKeyPath: v.string(null),
  passphrase: v.string(null, true),
  interactiveAuth: v.alternatives(v.boolean(), v.array(v.string())),
  algorithms: v.any(),
  sshConfigPath: v.string(),
  sshCustomParams: v.string(),
  secure: v.oneOf(true, false, 'implicit'),
  secureOptions: v.object({}, null),
  remotePath: v.required(v.string()),
  uploadOnSave: v.boolean(),
  useTempFile: v.boolean(),
  openSsh: v.boolean(),
  downloadOnOpen: v.boolean('confirm'),
  ignore: v.array(v.string()),
  ignoreFile: v.string(),
  watcher: v.object({
    files: v.string(false, null),
    autoUpload: v.boolean(),
    autoDelete: v.boolean(),
  }),
  concurrency: v.number({ integer: true }),
  syncOption: v.object({
    delete: v.boolean(),
    skipCreate: v.boolean(),
    ignoreExisting: v.boolean(),
    update: v.boolean(),
  }),
  remoteTimeOffsetInHours: v.number({ unsafe: true }),
  remote: v.string(),
  defaultProfile: v.string(),
  filePerm: v.alternatives(v.string(), v.number({ integer: true })),
  dirPerm: v.alternatives(v.string(), v.number({ integer: true })),
  limitOpenFilesOnRemote: v.alternatives(v.boolean(), v.number({ integer: true })),
  remoteExplorer: v.object({
    filesExclude: v.array(v.string()),
    order: v.number({ unsafe: true }),
  }),
});

const defaultConfig = {
  remotePath: './',
  uploadOnSave: false,
  useTempFile: false,
  openSsh: false,
  downloadOnOpen: false,
  ignore: [],
  concurrency: 4,
  protocol: 'sftp',
  connectTimeout: 10 * 1000,
  interactiveAuth: false,
  secure: false,
  remoteTimeOffsetInHours: 0,
  remoteExplorer: {
    order: 0,
  },
};

/**
 * Fill in defaults for everything the config (after `remote` and ~/.ssh/config have been
 * applied) leaves unset. `remoteExplorer` is merged key by key, so setting one of its
 * options doesn't drop the default of the other.
 */
export function withDefaults<T extends { remoteExplorer?: object }>(config: T): T {
  return {
    ...defaultConfig,
    ...config,
    remoteExplorer: {
      ...defaultConfig.remoteExplorer,
      ...config.remoteExplorer,
    },
  };
}

function getConfigPath(basePath) {
  return path.join(basePath, CONFIG_PATH);
}

export function validateConfig(config) {
  return v.validate(config, configScheme);
}

function pathExists(file: string): Promise<boolean> {
  return fs.promises.access(file).then(
    () => true,
    () => false
  );
}

/** Parse a JSON file. A BOM is ignored, and a syntax error names the file. */
async function readJson(file: string): Promise<any> {
  const text = (await fs.promises.readFile(file, 'utf8')).replace(/^\uFEFF/, '');
  try {
    return JSON.parse(text);
  } catch (error) {
    error.message = `${file}: ${error.message}`;
    throw error;
  }
}

export function readConfigsFromFile(configPath): Promise<any[]> {
  return readJson(configPath).then(config => {
    // Defaults are applied later (withDefaults), after the `remote` user setting and
    // ~/.ssh/config, so those can fill in values the file leaves out.
    return Array.isArray(config) ? config : [config];
  });
}

export function tryLoadConfigs(workspace): Promise<any[]> {
  const configPath = getConfigPath(workspace);
  return pathExists(configPath).then(
    exist => {
      if (exist) {
        return readConfigsFromFile(configPath);
      }
      return [];
    },
    _ => []
  );
}


export function newConfig(basePath) {
  const configPath = getConfigPath(basePath);

  return pathExists(configPath)
    .then(async exist => {
      if (exist) {
        return showTextDocument(vscode.Uri.file(configPath));
      }

      await fs.promises.mkdir(path.dirname(configPath), { recursive: true });
      const config = {
        name: 'My Server',
        host: 'localhost',
        protocol: 'sftp',
        port: 22,
        username: 'username',
        remotePath: '/',
        uploadOnSave: false,
        useTempFile: false,
        openSsh: false,
      };
      await fs.promises.writeFile(configPath, JSON.stringify(config, null, 4) + '\n');
      return showTextDocument(vscode.Uri.file(configPath));
    })
    .catch(reportError);
}
