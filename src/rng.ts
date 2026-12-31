/** Randomness for the page. The UI uses `DEFAULT_BYTES`; tests inject a seeded source. */
export type RandomBytes = (n: number) => Uint8Array;

/** crypto.getRandomValues: fresh bytes for every key the page makes. */
export const cryptoBytes: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

/** The only byte source the UI uses. A unit test pins it to `cryptoBytes`. */
export const DEFAULT_BYTES: RandomBytes = cryptoBytes;
