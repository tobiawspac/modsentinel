/**
 * Minimal static parser for .class files (JVM constant pool + bytecode statistics).
 * Runs nothing, only reads bytes.
 */

export interface MethodRef {
  owner: string;
  name: string;
  desc: string;
}

export interface ClassAnalysis {
  /** Internal class name, e.g. net/fabric/xubkSvpw */
  name: string;
  simpleName: string;
  utf8: string[];
  stringRefs: string[];
  classRefs: string[];
  methodRefs: MethodRef[];
  i2cCount: number;
  appendAfterI2c: number;
  sipushCount: number;
  methodCount: number;
  codeBytes: number;
  looksObfuscated: boolean;
  /** Strings assembled arithmetically (bipush/sipush/ldc + isub/ixor + i2c + append) – runtime deobfuscation. */
  rebuilt: string[];
}

const decoder = new TextDecoder('utf-8');

/**
 * Suspicious class names: underscores in the name or a long run of consonants inside one
 * CamelCase segment (typical of obfuscators). Normal names like CrystalPvpBot are not flagged –
 * segments (Crystal, Pvp, Bot) are evaluated separately.
 */
export function looksObfuscatedName(simpleName: string): boolean {
  if (simpleName.length < 5) return false;
  for (const part of simpleName.split('$')) {
    if (part.length < 5) continue;
    if (/_/.test(part)) return true;
    const segs = part.split(/(?=[A-Z])|[_$]/).filter(Boolean);
    for (const seg of segs) {
      // random name alternating letters and digits (e.g. p78e5d1dbaa0b);
      // a plain "Class12247" / "sha256Sum" (word + number) does not count here
      if (
        seg.length >= 10 &&
        /^[A-Za-z0-9]+$/.test(seg) &&
        (seg.match(/[A-Za-z]/g)?.length ?? 0) >= 3 &&
        (seg.match(/\d/g)?.length ?? 0) >= 3 &&
        (seg.match(/[A-Za-z]\d|\d[A-Za-z]/g)?.length ?? 0) >= 4
      ) {
        return true;
      }
      // long run of consonants (e.g. Btrfgj, dvnvurh) or a pronounced cluster at the start of a longer segment
      if (/[bcdfghjklmnpqrstvwxz]{6,}/i.test(seg)) return true;
      if (seg.length >= 6 && /^[bcdfghjklmnpqrstvwxz]{4,}/i.test(seg)) return true;
    }
  }
  return false;
}

// JVM instruction operand lengths (excluding tableswitch/lookupswitch/wide, handled separately).
const OP_LEN = buildOpLen();

function buildOpLen(): Int8Array {
  const t = new Int8Array(256); // default 0 operands
  // aload/astore/iload/... with an index (1 byte)
  for (let op = 0x15; op <= 0x19; op++) t[op] = 1;
  for (let op = 0x36; op <= 0x3a; op++) t[op] = 1;
  t[0x10] = 1; // bipush
  t[0x11] = 2; // sipush
  t[0x12] = 1; // ldc
  t[0x13] = 2; // ldc_w
  t[0x14] = 2; // ldc2_w
  t[0x84] = 2; // iinc
  // ifeq..jsr (0x99..0xa8)
  for (let op = 0x99; op <= 0xa8; op++) t[op] = 2;
  t[0xa9] = 1; // ret
  // 0xaa tableswitch, 0xab lookupswitch -> special
  // 0xac..0xb1 jsou returns (0)
  for (let op = 0xb2; op <= 0xb8; op++) t[op] = 2; // field + invokevirtual/special/static
  t[0xb9] = 4; // invokeinterface
  t[0xba] = 4; // invokedynamic
  t[0xbb] = 2; // new
  t[0xbc] = 1; // newarray
  t[0xbd] = 2; // anewarray
  t[0xc0] = 2; // checkcast
  t[0xc1] = 2; // instanceof
  // 0xc4 wide -> special
  t[0xc5] = 3; // multianewarray
  t[0xc6] = 2; // ifnull
  t[0xc7] = 2; // ifnonnull
  t[0xc8] = 4; // goto_w
  t[0xc9] = 4; // jsr_w
  return t;
}

export function parseClass(bytes: Uint8Array): ClassAnalysis | null {
  try {
    return parseClassInner(bytes);
  } catch {
    return null;
  }
}

function parseClassInner(bytes: Uint8Array): ClassAnalysis | null {
  if (bytes.length < 10) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(0) !== 0xcafebabe) return null;
  let p = 8;
  const cpCount = view.getUint16(p);
  p += 2;

  const utf8ByIndex: (string | null)[] = new Array(cpCount).fill(null);
  const classNameIdx = new Map<number, number>();
  const stringIdx = new Map<number, number>();
  const natIdx = new Map<number, { name: number; desc: number }>();
  const methodRefRaw: { cls: number; nat: number; cpIndex: number }[] = [];
  const fieldRefRaw: { cls: number; nat: number; cpIndex: number }[] = [];
  const intConsts = new Map<number, number>();

  const u2 = () => {
    const v = view.getUint16(p);
    p += 2;
    return v;
  };
  const u4 = () => {
    const v = view.getUint32(p);
    p += 4;
    return v;
  };

  for (let i = 1; i < cpCount; i++) {
    const tag = bytes[p++];
    switch (tag) {
      case 1: {
        const len = u2();
        utf8ByIndex[i] = decoder.decode(bytes.subarray(p, p + len));
        p += len;
        break;
      }
      case 3:
        intConsts.set(i, view.getInt32(p));
        p += 4;
        break;
      case 4:
        p += 4;
        break;
      case 5:
      case 6:
        p += 8;
        i++; // long/double occupy two slots
        break;
      case 7:
        classNameIdx.set(i, u2());
        break;
      case 8:
        stringIdx.set(i, u2());
        break;
      case 9:
      case 10:
      case 11: {
        const cls = u2();
        const nat = u2();
        if (tag === 10 || tag === 11) methodRefRaw.push({ cls, nat, cpIndex: i });
        else fieldRefRaw.push({ cls, nat, cpIndex: i });
        break;
      }
      case 12:
        natIdx.set(i, { name: u2(), desc: u2() });
        break;
      case 15:
        p += 3;
        break;
      case 16:
      case 19:
      case 20:
        p += 2;
        break;
      case 17:
      case 18:
        p += 4;
        break;
      default:
        return null; // unknown tag -> give up
    }
  }

  const utf8: string[] = [];
  for (let i = 1; i < cpCount; i++) {
    const s = utf8ByIndex[i];
    if (s !== null && s !== undefined) utf8.push(s);
  }
  const rebuilt: string[] = [];

  const resolveClass = (idx: number): string | null => {
    const n = classNameIdx.get(idx);
    if (n === undefined) return null;
    return utf8ByIndex[n] ?? null;
  };
  const resolveNat = (idx: number) => {
    const n = natIdx.get(idx);
    if (!n) return null;
    return { name: utf8ByIndex[n.name] ?? '', desc: utf8ByIndex[n.desc] ?? '' };
  };

  const classRefs = new Set<string>();
  for (const idx of classNameIdx.keys()) {
    const c = resolveClass(idx);
    if (c) classRefs.add(c);
  }
  const stringRefs: string[] = [];
  for (const [idx] of stringIdx) {
    const s = utf8ByIndex[stringIdx.get(idx)!];
    if (s) stringRefs.push(s);
  }
  const methodRefs: MethodRef[] = [];
  const methodRefByCp = new Map<number, MethodRef>();
  for (const raw of methodRefRaw) {
    const owner = resolveClass(raw.cls);
    const nat = resolveNat(raw.nat);
    if (owner && nat) {
      const mr = { owner, name: nat.name, desc: nat.desc };
      methodRefs.push(mr);
      methodRefByCp.set(raw.cpIndex, mr);
    }
  }

  // access_flags (2), this_class (2), super_class (2)
  p += 2; // access_flags
  const thisIdx = view.getUint16(p);
  p += 4; // this_class + super_class
  const thisName = resolveClass(thisIdx) ?? '';

  // interfaces
  const ifaceCount = u2();
  p += ifaceCount * 2;

  const skipAttributes = () => {
    const n = u2();
    for (let i = 0; i < n; i++) {
      p += 2;
      const len = u4();
      p += len;
    }
  };

  // fields
  const fieldsCount = u2();
  for (let i = 0; i < fieldsCount; i++) {
    p += 6;
    skipAttributes();
  }

  let i2cCount = 0;
  let appendAfterI2c = 0;
  let sipushCount = 0;
  let methodCount = 0;
  let codeBytes = 0;

  const methodsCount = u2();
  for (let m = 0; m < methodsCount; m++) {
    p += 6; // access, name, desc
    methodCount++;
    const attrCount = u2();
    for (let a = 0; a < attrCount; a++) {
      const nameIdx = u2();
      const attrLen = u4();
      const attrEnd = p + attrLen;
      if (utf8ByIndex[nameIdx] === 'Code' && attrLen >= 14) {
        p += 4; // max_stack, max_locals
        const codeLen = u4();
        const codeStart = p;
        codeBytes += codeLen;
        const stats = analyzeBytecode(bytes, codeStart, codeLen, methodRefByCp, intConsts);
        i2cCount += stats.i2c;
        appendAfterI2c += stats.appendAfterI2c;
        sipushCount += stats.sipush;
        for (const s of stats.rebuilt) {
          if (s.length >= 4) rebuilt.push(s);
        }
      }
      p = attrEnd;
    }
  }

  const simpleName = thisName.includes('/') ? thisName.slice(thisName.lastIndexOf('/') + 1) : thisName;
  return {
    name: thisName,
    simpleName,
    utf8,
    stringRefs,
    classRefs: [...classRefs],
    methodRefs,
    i2cCount,
    appendAfterI2c,
    sipushCount,
    methodCount,
    codeBytes,
    looksObfuscated: looksObfuscatedName(simpleName),
    rebuilt,
  };
}

/**
 * Walks the bytecode and counts suspicious patterns:
 *  - i2c (0x92): number-to-character conversion, typical of arithmetic string obfuscation
 *  - sipush (0x11): push of constants when assembling strings
 *  - invokevirtual append right after i2c
 */
function analyzeBytecode(
  bytes: Uint8Array,
  start: number,
  len: number,
  methodRefByCp: Map<number, MethodRef>,
  intConsts: Map<number, number>,
): { i2c: number; appendAfterI2c: number; sipush: number; rebuilt: string[] } {
  let pc = 0;
  let i2c = 0;
  let appendAfterI2c = 0;
  let sipush = 0;
  let pendingI2c = 0;
  const end = Math.min(len, bytes.length - start);
  const rebuilt: string[] = [];
  const stack: number[] = [];
  const chars: string[] = [];
  const MAX_CHARS = 20000;

  while (pc < end) {
    const op = bytes[start + pc];
    pendingI2c = pendingI2c > 0 ? pendingI2c - 1 : 0;

    if (op === 0x92) {
      // i2c
      i2c++;
      pendingI2c = 4;
      const v = stack.length ? stack.pop()! : 0;
      if (chars.length < MAX_CHARS) chars.push(String.fromCharCode(v & 0xffff));
    } else if (op === 0x11) {
      // sipush
      sipush++;
      if (pc + 2 < end) {
        stack.push((((bytes[start + pc + 1] << 8) | bytes[start + pc + 2]) << 16) >> 16);
      }
    } else if (op === 0x10) {
      // bipush
      if (pc + 1 < end) stack.push((bytes[start + pc + 1] << 24) >> 24);
    } else if (op === 0x12) {
      // ldc
      if (pc + 1 < end) {
        const v = intConsts.get(bytes[start + pc + 1]);
        if (v !== undefined) stack.push(v);
      }
    } else if (op === 0x13) {
      // ldc_w
      if (pc + 2 < end) {
        const idx = (bytes[start + pc + 1] << 8) | bytes[start + pc + 2];
        const v = intConsts.get(idx);
        if (v !== undefined) stack.push(v);
      }
    } else if (op >= 0x02 && op <= 0x08) {
      stack.push(op - 0x03); // iconst_m1..iconst_5
    } else if (
      op === 0x60 || op === 0x64 || op === 0x68 ||
      op === 0x7e || op === 0x80 || op === 0x82
    ) {
      const b = stack.length ? stack.pop()! : 0;
      const a = stack.length ? stack.pop()! : 0;
      let r = 0;
      if (op === 0x60) r = (a + b) | 0;
      else if (op === 0x64) r = (a - b) | 0;
      else if (op === 0x68) r = Math.imul(a, b);
      else if (op === 0x7e) r = a & b;
      else if (op === 0x80) r = a | b;
      else r = a ^ b;
      stack.push(r);
    } else if (op === 0xb6) {
      // invokevirtual: CP index (2 bytes) – read it and try to find "append" in methodRefs
      if (pc + 2 < end) {
        const idx = (bytes[start + pc + 1] << 8) | bytes[start + pc + 2];
        const mr = methodRefByCp.get(idx);
        if (mr && mr.name === 'append' && pendingI2c > 0) {
          appendAfterI2c++;
          pendingI2c = 0;
        }
      }
    }

    // instruction length
    if (op === 0xaa) {
      // tableswitch
      const pad = (4 - ((pc + 1) % 4)) % 4;
      const base = pc + 1 + pad;
      if (base + 12 > end) break;
      const low = readS4(bytes, start + base + 4);
      const high = readS4(bytes, start + base + 8);
      const count = high - low + 1;
      pc = base + 12 + Math.max(0, count) * 4;
      continue;
    }
    if (op === 0xab) {
      // lookupswitch
      const pad = (4 - ((pc + 1) % 4)) % 4;
      const base = pc + 1 + pad;
      if (base + 8 > end) break;
      const npairs = readS4(bytes, start + base + 4);
      pc = base + 8 + Math.max(0, npairs) * 8;
      continue;
    }
    if (op === 0xc4) {
      // wide: wide <opcode> <index2> [const2]
      if (pc + 1 >= end) break;
      const sub = bytes[start + pc + 1];
      pc += sub === 0x84 ? 6 : 4;
      continue;
    }
    const l = OP_LEN[op] ?? 0;
    pc += 1 + l;
  }
  if (chars.length > 0) rebuilt.push(chars.join(''));
  return { i2c, appendAfterI2c, sipush, rebuilt };
}

function readS4(bytes: Uint8Array, off: number): number {
  return (
    (bytes[off] << 24) | (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3]
  );
}
