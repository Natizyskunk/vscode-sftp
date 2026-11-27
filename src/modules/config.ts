import * as vscode from 'vscode';
import * as fse from 'fs-extra';
import * as path from 'path';
import * as Joi from 'joi';
import { CONFIG_PATH } from '../constants';
import { reportError } from '../helper';
import { showTextDocument } from '../host';

const nullable = schema => schema.optional().allow(null);

// `.unsafe()` keeps accepting numbers above 2^53 for the non-integer fields, as joi 10 did.
const configScheme = Joi.object({
  name: Joi.string(),
  context: Joi.string(),
  protocol: Joi.any().valid('sftp', 'ftp', 'local'),
  host: Joi.string().required(),
  port: Joi.number().integer(),
  connectTimeout: Joi.number().integer(),
  username: Joi.string().required(),
  password: nullable(Joi.string()),
  agent: nullable(Joi.string()),
  privateKeyPath: nullable(Joi.string()),
  passphrase: nullable(Joi.string().allow(true)),
  interactiveAuth: Joi.alternatives()
    .try(Joi.boolean(), Joi.array().items(Joi.string()))
    .optional(),
  algorithms: Joi.any(),
  sshConfigPath: Joi.string(),
  sshCustomParams: Joi.string(),
  secure: Joi.any().valid(true, false, 'implicit'),
  secureOptions: nullable(Joi.object()),
  remotePath: Joi.string().required(),
  uploadOnSave: Joi.boolean(),
  useTempFile: Joi.boolean(),
  openSsh: Joi.boolean(),
  downloadOnOpen: Joi.boolean().allow('confirm'),
  ignore: Joi.array().min(0).items(Joi.string()),
  ignoreFile: Joi.string(),
  watcher: Joi.object({
    files: Joi.string().allow(false, null),
    autoUpload: Joi.boolean(),
    autoDelete: Joi.boolean(),
  }),
  concurrency: Joi.number().integer(),
  syncOption: Joi.object({
    delete: Joi.boolean(),
    skipCreate: Joi.boolean(),
    ignoreExisting: Joi.boolean(),
    update: Joi.boolean(),
  }),
  remoteTimeOffsetInHours: Joi.number().unsafe(),
  remote: Joi.string(),
  defaultProfile: Joi.string(),
  filePerm: Joi.alternatives().try(Joi.string(), Joi.number().integer()),
  dirPerm: Joi.alternatives().try(Joi.string(), Joi.number().integer()),
  limitOpenFilesOnRemote: Joi.alternatives().try(Joi.boolean(), Joi.number().integer()),
  remoteExplorer: Joi.object({
    filesExclude: Joi.array().min(0).items(Joi.string()),
    order: Joi.number().unsafe(),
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
  const { error } = configScheme.validate(config, {
    allowUnknown: true,
    convert: false,
  });
  return error;
}

export function readConfigsFromFile(configPath): Promise<any[]> {
  return fse.readJson(configPath).then(config => {
    // Defaults are applied later (withDefaults), after the `remote` user setting and
    // ~/.ssh/config, so those can fill in values the file leaves out.
    return Array.isArray(config) ? config : [config];
  });
}

export function tryLoadConfigs(workspace): Promise<any[]> {
  const configPath = getConfigPath(workspace);
  return fse.pathExists(configPath).then(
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

  return fse
    .pathExists(configPath)
    .then(exist => {
      if (exist) {
        return showTextDocument(vscode.Uri.file(configPath));
      }

      return fse
        .outputJson(
          configPath,
          {
            name: 'My Server',
            host: 'localhost',
            protocol: 'sftp',
            port: 22,
            username: 'username',
            remotePath: '/',
            uploadOnSave: false,
            useTempFile: false,
            openSsh: false,
          },
          { spaces: 4 }
        )
        .then(() => showTextDocument(vscode.Uri.file(configPath)));
    })
    .catch(reportError);
}
