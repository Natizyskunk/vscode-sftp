// Remembers local files the extension itself just handled: files uploaded on save and
// files written by downloads. The file watcher skips them for a few seconds, so a save
// isn't uploaded twice (uploadOnSave + watcher.autoUpload) and a downloaded file isn't
// uploaded right back.

const SUPPRESS_MS = 3000;
const recent = new Map<string, number>();

export function markHandled(fsPath: string, now = Date.now()) {
  recent.set(fsPath, now);
}

export function wasHandledRecently(fsPath: string, now = Date.now()): boolean {
  const time = recent.get(fsPath);
  if (time === undefined) {
    return false;
  }
  if (now - time > SUPPRESS_MS) {
    recent.delete(fsPath);
    return false;
  }
  return true;
}
