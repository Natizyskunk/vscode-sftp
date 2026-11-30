// Reading and creating sftp.json (fs-extra was replaced with plain fs).
import * as fs from 'fs';
jest.mock('../src/host', () => ({ ...jest.requireActual('../src/host'), showTextDocument: jest.fn(() => Promise.resolve()) }));
import * as os from 'os';
import * as path from 'path';
import { readConfigsFromFile, tryLoadConfigs, newConfig } from '../src/modules/config';

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sftp-config-test-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const configFile = () => path.join(dir, '.vscode', 'sftp.json');
function writeConfig(text: string) {
  fs.mkdirSync(path.join(dir, '.vscode'));
  fs.writeFileSync(configFile(), text);
}

test('a single config becomes a list of one', async () => {
  writeConfig('{"host": "h"}');
  expect(await readConfigsFromFile(configFile())).toEqual([{ host: 'h' }]);
});

test('a list of configs is kept', async () => {
  writeConfig('[{"host": "a"}, {"host": "b"}]');
  expect(await tryLoadConfigs(dir)).toEqual([{ host: 'a' }, { host: 'b' }]);
});

test('a UTF-8 BOM is ignored', async () => {
  writeConfig('﻿{"host": "h"}');
  expect(await readConfigsFromFile(configFile())).toEqual([{ host: 'h' }]);
});

test('a syntax error names the file', async () => {
  writeConfig('{"host": ');
  await expect(readConfigsFromFile(configFile())).rejects.toThrow(configFile() + ':');
});

test('no config file gives no configs', async () => {
  expect(await tryLoadConfigs(dir)).toEqual([]);
});

test('newConfig creates .vscode/sftp.json with a template, 4-space indented', async () => {
  await newConfig(dir);
  const text = fs.readFileSync(configFile(), 'utf8');
  expect(text).toMatch(/^\{\n {4}"name": "My Server",\n/);
  expect(text.endsWith('}\n')).toBe(true);
  expect(JSON.parse(text)).toMatchObject({ host: 'localhost', protocol: 'sftp', port: 22, remotePath: '/' });
});

test('newConfig leaves an existing config alone', async () => {
  writeConfig('{"host": "mine"}');
  await newConfig(dir);
  expect(fs.readFileSync(configFile(), 'utf8')).toBe('{"host": "mine"}');
});
