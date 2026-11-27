//@ts-check

'use strict';

const path = require('path');

/**@type {import('webpack').Configuration}*/
const config = {
  target: 'node',

  entry: './src/extension.ts',
  output: {
    path: path.resolve(__dirname, 'dist'),
    filename: 'extension.js',
    libraryTarget: 'commonjs2',
    devtoolModuleFilenameTemplate: '../[resource-path]',
  },
  devtool: 'source-map',
  externals: [
    {
      vscode: 'commonjs vscode',
      ssh2: 'commonjs ssh2',
    },
    // Some dependencies require built-ins as `node:os` etc., which Node only supports
    // from 14.18. VS Code 1.64 (our minimum) ships Node 14.16, so drop the prefix.
    ({ request }, callback) => {
      if (request && request.startsWith('node:')) {
        return callback(null, `commonjs ${request.slice('node:'.length)}`);
      }
      callback();
    },
  ],
  resolve: {
    extensions: ['.ts', '.js'],
  },
  module: {
    rules: [
      {
        test: /\.ts$/,
        exclude: /node_modules/,
        use: [
          {
            loader: 'ts-loader',
          },
        ],
      },
    ],
  },
};

module.exports = config;
