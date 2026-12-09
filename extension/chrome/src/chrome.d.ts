/** Minimal typing for the chrome.* extension APIs (no @types/chrome in this repo). */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
declare const chrome: any;
/** Set by scripts/build-extension.mjs. */
declare const __API__: string;
declare const __MARK_PATH__: string;
/** True in the Firefox build (scripts/build-extension.mjs --firefox). */
declare const __FIREFOX__: boolean;
