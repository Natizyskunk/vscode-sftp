import * as vscode from 'vscode';

const spinners = {
  dots: {
    interval: 80,
    frames: ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'],
  },
};

enum Status {
  ok = 1,
  warn,
  error,
}

export default class StatusBarItem {
  static Status = Status;

  private _name: (() => string) | string;
  private tooltip: string | (() => string | vscode.MarkdownString);
  private statusBarItem: vscode.StatusBarItem;
  private spinnerTimer: ReturnType<typeof setInterval> | null = null;
  private resetTimer: ReturnType<typeof setTimeout> | null = null;
  private curFrameOfSpinner: number = 0;
  private spinnerUsers = 0;
  private text: string;
  private status: Status = Status.ok;
  private spinner: {
    interval: number;
    frames: string[];
  };

  constructor(name: (() => string) | string, tooltip: string | (() => string | vscode.MarkdownString), command: string) {
    this._name = name;
    this.tooltip = tooltip;
    this.statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left);
    this.statusBarItem.command = command;
    this.spinner = spinners.dots;
    this.reset = this.reset.bind(this);
    this.reset();
  }

  private get name() {
    return typeof this._name === 'function' ? this._name() : this._name;
  }

  updateStatus(status: Status) {
    this.status = status;
    this._render();
  }

  getText() {
    return this.statusBarItem.text;
  }

  show() {
    this.statusBarItem.show();
  }

  hide() {
    this.statusBarItem.hide();
  }

  /** Replace the tooltip: a string, or a function that builds it on every reset. */
  setTooltip(tooltip: string | (() => string | vscode.MarkdownString)) {
    this.tooltip = tooltip;
    this.reset();
  }

  isSpinning() {
    return this.spinnerTimer !== null;
  }

  startSpinner() {
    // Several transfers can run at once; spin until the last one stops.
    this.spinnerUsers += 1;
    if (this.spinnerTimer) {
      return;
    }

    const totalFrame = this.spinner.frames.length;
    this.spinnerTimer = setInterval(() => {
      this.curFrameOfSpinner = (this.curFrameOfSpinner + 1) % totalFrame;
      this._render();
    }, this.spinner.interval);
    this._render();
  }

  stopSpinner() {
    this.spinnerUsers = Math.max(0, this.spinnerUsers - 1);
    if (this.spinnerUsers > 0) {
      return;
    }
    if (this.spinnerTimer) {
      clearInterval(this.spinnerTimer);
    }
    this.spinnerTimer = null;
    this.curFrameOfSpinner = 0;
    this._render();
  }

  showMsg(text: string, hideAfterTimeout?: number);
  showMsg(text: string, tooltip: string, hideAfterTimeout?: number);
  showMsg(text: string, tooltip?: string | number, hideAfterTimeout?: number) {
    if (typeof tooltip === 'number') {
      hideAfterTimeout = tooltip;
      tooltip = text;
    }

    if (this.resetTimer) {
      clearTimeout(this.resetTimer);
      this.resetTimer = null;
    }

    this.text = text;
    this.statusBarItem.tooltip = tooltip;
    this._render();
    if (hideAfterTimeout) {
      this.resetTimer = setTimeout(this.reset, hideAfterTimeout);
    }
  }

  private _render() {
    if (this.isSpinning()) {
      this.statusBarItem.text = this.spinner.frames[this.curFrameOfSpinner] + ' ' + this.text;
    } else if (this.name === this.text) {
      switch (this.status) {
        case Status.ok:
          this.statusBarItem.text = this.text;
          break;
        case Status.warn:
          this.statusBarItem.text = `$(alert) ${this.text}`;
          break;
        case Status.error:
          this.statusBarItem.text = `$(issue-opened) ${this.text}`;
          break;
        default:
          this.statusBarItem.text = this.text;
      }
    } else {
      this.statusBarItem.text = this.text;
    }
  }

  reset() {
    this.text = this.name;
    this._applyTooltip();
    this._render();
  }

  /**
   * Rebuild the tooltip (e.g. the profile list after configs were loaded). Left alone
   * while a message such as a running transfer is shown; reset() rebuilds it after that.
   */
  refreshTooltip() {
    if (this.text === this.name) {
      this._applyTooltip();
    }
  }

  private _applyTooltip() {
    this.statusBarItem.tooltip = typeof this.tooltip === 'function' ? this.tooltip() : this.tooltip;
  }
}
