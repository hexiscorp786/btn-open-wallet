import zlib from 'node:zlib';
import { config } from '../config.js';
import { b64u } from './util.js';

// W3C Bitstring Status List. Bit 0 is the most significant bit of the first byte.
export const newBits = () => Buffer.alloc(config.statusListSize / 8);
export const getBit = (buf, i) => (buf[i >> 3] & (0x80 >> (i & 7))) !== 0;
export function setBit(buf, i, on) {
  if (on) buf[i >> 3] |= 0x80 >> (i & 7);
  else buf[i >> 3] &= ~(0x80 >> (i & 7)) & 0xff;
  return buf;
}
export const encodeList = (buf) => `u${b64u.enc(zlib.gzipSync(buf))}`;
export function decodeList(s) {
  if (!s.startsWith('u')) throw new Error('Unsupported status list encoding');
  return zlib.gunzipSync(b64u.dec(s.slice(1)));
}
