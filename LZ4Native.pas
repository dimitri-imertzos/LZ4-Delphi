unit LZ4Native;

{ ============================================================================
  LZ4Native - pure Object Pascal port of LZ4 v1.10.0 (no DLL, no .obj files)

    * Block decoder           (lz4.c   : LZ4_decompress_safe*, streaming decode)
    * LZ4 HC compressor        (lz4hc.c : levels 1..12, mid / hash-chain / optimal)
    * Streaming HC compression (LZ4_compress_HC_continue and friends)

  The compressor is a line-by-line port of lz4hc.c, including its dictionary
  and buffer-reuse rules, so it produces the same bytes as the C library
  for the same input and call sequence. The decoder is a compact, fully
  bounds-checked rewrite of LZ4_decompress_generic (safe mode only).

  Not ported (not needed by LZ4Stream.pas): the fast compressor
  (LZ4_compress_fast / _default), the LZ4F frame format, dictionary
  contexts (LZ4_attach_HC_dictionary), destSize / fillOutput modes and
  LZ4_decompress_fast (deprecated, unsafe).

  Little-endian targets only (Win32, Win64, Linux x86/x64, ARM64).

  Original C code: Copyright (C) 2011-2023, Yann Collet. BSD 2-Clause License.
  https://github.com/lz4/lz4
  ============================================================================ }

{$IFDEF FPC}
  {$MODE DELPHI}
  {$GOTO ON}
{$ENDIF}
{$POINTERMATH ON}
{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}
{$BOOLEVAL OFF}

interface

const
  LZ4_VERSION_MAJOR   = 1;
  LZ4_VERSION_MINOR   = 10;
  LZ4_VERSION_RELEASE = 0;
  LZ4_VERSION_NUMBER  = LZ4_VERSION_MAJOR * 10000 + LZ4_VERSION_MINOR * 100 + LZ4_VERSION_RELEASE;

  LZ4_MAX_INPUT_SIZE  = $7E000000;

  LZ4HC_CLEVEL_MIN     = 2;
  LZ4HC_CLEVEL_DEFAULT = 9;
  LZ4HC_CLEVEL_OPT_MIN = 10;
  LZ4HC_CLEVEL_MAX     = 12;

  LZ4HC_DICTIONARY_LOGSIZE = 16;
  LZ4HC_MAXD               = 1 shl LZ4HC_DICTIONARY_LOGSIZE;
  LZ4HC_HASH_LOG           = 15;
  LZ4HC_HASHTABLESIZE      = 1 shl LZ4HC_HASH_LOG;

type
  { HC compression state (LZ4HC_CCtx_internal). Treat as opaque. }
  LZ4_streamHC_t = record
    hashTable: array[0..LZ4HC_HASHTABLESIZE - 1] of Cardinal;
    chainTable: array[0..LZ4HC_MAXD - 1] of Word;
    EndPtr: PByte;
    prefixStart: PByte;
    dictStart: PByte;
    dictLimit: Cardinal;
    lowLimit: Cardinal;
    nextToUpdate: Cardinal;
    compressionLevel: SmallInt;
    favorDecSpeed: ShortInt;
    dirty: ShortInt;
  end;
  PLZ4_streamHC_t = ^LZ4_streamHC_t;

  { Streaming decoder state (LZ4_streamDecode_t_internal). Treat as opaque. }
  LZ4_streamDecode_t = record
    externalDict: PByte;
    prefixEnd: PByte;
    extDictSize: NativeUInt;
    prefixSize: NativeUInt;
  end;
  PLZ4_streamDecode_t = ^LZ4_streamDecode_t;

{ ---- common ---- }
function LZ4_versionNumber: Integer;
function LZ4_compressBound(inputSize: Integer): Integer;

{ ---- decompression ---- }
function LZ4_decompress_safe(src, dst: Pointer; compressedSize, dstCapacity: Integer): Integer;
function LZ4_decompress_safe_usingDict(src, dst: Pointer; compressedSize, dstCapacity: Integer;
  dictStart: Pointer; dictSize: Integer): Integer;

function LZ4_createStreamDecode: PLZ4_streamDecode_t;
function LZ4_freeStreamDecode(stream: PLZ4_streamDecode_t): Integer;
function LZ4_setStreamDecode(stream: PLZ4_streamDecode_t; dictionary: Pointer; dictSize: Integer): Integer;
function LZ4_decompress_safe_continue(stream: PLZ4_streamDecode_t; src, dst: Pointer;
  compressedSize, dstCapacity: Integer): Integer;

{ ---- HC compression ---- }
function LZ4_sizeofStateHC: Integer;
function LZ4_compress_HC(src, dst: Pointer; srcSize, dstCapacity, compressionLevel: Integer): Integer;
function LZ4_compress_HC_extStateHC(state: Pointer; src, dst: Pointer;
  srcSize, dstCapacity, compressionLevel: Integer): Integer;

function LZ4_createStreamHC: PLZ4_streamHC_t;
function LZ4_freeStreamHC(stream: PLZ4_streamHC_t): Integer;
function LZ4_initStreamHC(buffer: Pointer; size: NativeUInt): PLZ4_streamHC_t;
procedure LZ4_resetStreamHC(stream: PLZ4_streamHC_t; compressionLevel: Integer);
procedure LZ4_resetStreamHC_fast(stream: PLZ4_streamHC_t; compressionLevel: Integer);
procedure LZ4_setCompressionLevel(stream: PLZ4_streamHC_t; compressionLevel: Integer);
procedure LZ4_favorDecompressionSpeed(stream: PLZ4_streamHC_t; favor: Integer);
function LZ4_loadDictHC(stream: PLZ4_streamHC_t; dictionary: Pointer; dictSize: Integer): Integer;
function LZ4_saveDictHC(stream: PLZ4_streamHC_t; safeBuffer: Pointer; dictSize: Integer): Integer;
function LZ4_compress_HC_continue(stream: PLZ4_streamHC_t; src, dst: Pointer;
  srcSize, dstCapacity: Integer): Integer;

implementation

{ ============================================================================
  Constants and types
  ============================================================================ }

const
  MINMATCH         = 4;
  LASTLITERALS     = 5;
  MFLIMIT          = 12;
  LZ4_minLength    = MFLIMIT + 1;
  ML_BITS          = 4;
  ML_MASK          = 15;
  RUN_MASK         = 15;
  LZ4_DISTANCE_MAX = 65535;
  KB64             = 65536;
  GB1              = Cardinal(1) shl 30;
  GB2              = Cardinal(2) shl 30;

  LZ4HC_HASHSIZE       = 4;
  LZ4MID_HASHSIZE      = 8;
  LZ4MID_HASHLOG       = LZ4HC_HASH_LOG - 1;
  LZ4MID_HASHTABLESIZE = 1 shl LZ4MID_HASHLOG;

  OPTIMAL_ML        = (ML_MASK - 1) + MINMATCH;   { 18 }
  LZ4_OPT_NUM       = 1 shl 12;
  TRAILING_LITERALS = 3;

  PRIME32 = Cardinal(2654435761);
  PRIME_MID7: UInt64 = 58295818150454627;

type
  PU16 = ^Word;
  PU32 = ^Cardinal;
  PU64 = ^UInt64;

  TLimit = (notLimited, limitedOutput);
  TStrat = (lz4mid, lz4hc, lz4opt);
  TRepeatState = (rep_untested, rep_not, rep_confirmed);

  TCParams = record
    strat: TStrat;
    nbSearches: Integer;
    targetLength: Cardinal;
  end;

  TMatch = record
    off: Integer;
    len: Integer;
    back: Integer;   { negative value }
  end;

  TOptimal = record
    price: Integer;
    off: Integer;
    mlen: Integer;
    litlen: Integer;
  end;
  TOptArray = array[0..LZ4_OPT_NUM + TRAILING_LITERALS - 1] of TOptimal;
  POptArray = ^TOptArray;

const
  k_clTable: array[0..LZ4HC_CLEVEL_MAX] of TCParams = (
    (strat: lz4mid; nbSearches:     2; targetLength:  16),   { 0, unused }
    (strat: lz4mid; nbSearches:     2; targetLength:  16),   { 1, unused }
    (strat: lz4mid; nbSearches:     2; targetLength:  16),   { 2 }
    (strat: lz4hc;  nbSearches:     4; targetLength:  16),   { 3 }
    (strat: lz4hc;  nbSearches:     8; targetLength:  16),   { 4 }
    (strat: lz4hc;  nbSearches:    16; targetLength:  16),   { 5 }
    (strat: lz4hc;  nbSearches:    32; targetLength:  16),   { 6 }
    (strat: lz4hc;  nbSearches:    64; targetLength:  16),   { 7 }
    (strat: lz4hc;  nbSearches:   128; targetLength:  16),   { 8 }
    (strat: lz4hc;  nbSearches:   256; targetLength:  16),   { 9 }
    (strat: lz4opt; nbSearches:    96; targetLength:  64),   { 10 }
    (strat: lz4opt; nbSearches:   512; targetLength: 128),   { 11 }
    (strat: lz4opt; nbSearches: 16384; targetLength: LZ4_OPT_NUM) { 12 }
  );

  NoMatch: TMatch = (off: 0; len: 0; back: 0);

{ ============================================================================
  Memory helpers
  ============================================================================ }

function Read16(p: PByte): Word; inline;
begin
  Result := PU16(p)^;
end;

function Read32(p: PByte): Cardinal; inline;
begin
  Result := PU32(p)^;
end;

function Read64(p: PByte): UInt64; inline;
begin
  Result := PU64(p)^;
end;

procedure WriteLE16(p: PByte; v: Word); inline;
begin
  PU16(p)^ := v;
end;

{ number of identical low-order bytes (little endian); v <> 0 }
function NbCommonBytes64(v: UInt64): Cardinal; inline;
begin
  Result := 0;
  if Cardinal(v) = 0 then
  begin
    Result := 4;
    v := v shr 32;
  end;
  if (v and $FFFF) = 0 then
  begin
    Inc(Result, 2);
    v := v shr 16;
  end;
  if (v and $FF) = 0 then
    Inc(Result);
end;

{ number of identical high-order bytes (little endian); v <> 0 }
function NbCommonBytes32Rev(v: Cardinal): Cardinal; inline;
begin
  Result := 0;
  if (v and $FFFF0000) = 0 then
  begin
    Result := 2;
    v := Cardinal(v shl 16);
  end;
  if (v and $FF000000) = 0 then
    Inc(Result);
end;

function LZ4_count(pIn, pMatch, pInLimit: PByte): Cardinal;
var
  pStart: PByte;
  diff: UInt64;
begin
  pStart := pIn;
  while pIn < pInLimit - 7 do
  begin
    diff := Read64(pMatch) xor Read64(pIn);
    if diff = 0 then
    begin
      Inc(pIn, 8);
      Inc(pMatch, 8);
      Continue;
    end;
    Inc(pIn, NbCommonBytes64(diff));
    Exit(Cardinal(pIn - pStart));
  end;
  if (pIn < pInLimit - 3) and (Read32(pMatch) = Read32(pIn)) then
  begin
    Inc(pIn, 4);
    Inc(pMatch, 4);
  end;
  if (pIn < pInLimit - 1) and (Read16(pMatch) = Read16(pIn)) then
  begin
    Inc(pIn, 2);
    Inc(pMatch, 2);
  end;
  if (pIn < pInLimit) and (pMatch^ = pIn^) then
    Inc(pIn);
  Result := Cardinal(pIn - pStart);
end;

{ ============================================================================
  Common
  ============================================================================ }

function LZ4_versionNumber: Integer;
begin
  Result := LZ4_VERSION_NUMBER;
end;

function LZ4_compressBound(inputSize: Integer): Integer;
begin
  if Cardinal(inputSize) > Cardinal(LZ4_MAX_INPUT_SIZE) then
    Result := 0
  else
    Result := inputSize + inputSize div 255 + 16;
end;

{ ============================================================================
  Decompression
  ============================================================================ }

{ Safe block decoder.
  lowPrefix : start of decoded data contiguous with dst (= dst when none)
  dictStart/dictSize : external dictionary that logically precedes lowPrefix
  Returns decoded size, or a negative value on malformed input. }
function DecompressGeneric(src, dst: PByte; srcSize, outputSize: Integer;
  lowPrefix, dictStart: PByte; dictSize: NativeUInt): Integer;
label
  _output_error;
var
  ip, iend, op, oend, match, cpy, dictEnd: PByte;
  token: Cardinal;
  length, s, offset, k, restSize, prefixLen: NativeUInt;
begin
  if (src = nil) or (outputSize < 0) then
    Exit(-1);

  ip := src;
  iend := ip + srcSize;
  op := dst;
  oend := op + outputSize;

  if outputSize = 0 then
  begin
    if (srcSize = 1) and (ip^ = 0) then
      Exit(0);
    Exit(-1);
  end;
  if srcSize <= 0 then
    Exit(-1);

  if dictStart <> nil then
    dictEnd := dictStart + dictSize
  else
    dictEnd := nil;

  while True do
  begin
    if ip >= iend then
      goto _output_error;
    token := ip^;
    Inc(ip);

    { literal length }
    length := token shr ML_BITS;
    if length = RUN_MASK then
    begin
      if ip >= iend - RUN_MASK then
        goto _output_error;
      repeat
        s := ip^;
        Inc(ip);
        Inc(length, s);
        if ip > iend - RUN_MASK then
          goto _output_error;
        if length > NativeUInt(High(Integer)) then
          goto _output_error;
      until s <> 255;
    end;

    { literals }
    if (NativeInt(length) > (oend - op) - MFLIMIT) or
       (NativeInt(length) > (iend - ip) - (2 + 1 + LASTLITERALS)) then
    begin
      { must be the last sequence: consume input exactly, stay inside output }
      if (NativeInt(length) <> iend - ip) or (NativeInt(length) > oend - op) then
        goto _output_error;
      Move(ip^, op^, length);
      Inc(ip, length);
      Inc(op, length);
      Break;
    end;
    Move(ip^, op^, length);
    Inc(ip, length);
    Inc(op, length);

    { offset }
    offset := Read16(ip);
    Inc(ip, 2);

    { match length }
    length := token and ML_MASK;
    if length = ML_MASK then
    begin
      repeat
        s := ip^;
        Inc(ip);
        Inc(length, s);
        if ip > iend - LASTLITERALS + 1 then
          goto _output_error;
        if length > NativeUInt(High(Integer)) then
          goto _output_error;
      until s <> 255;
    end;
    Inc(length, MINMATCH);

    { last LASTLITERALS bytes must be literals }
    if NativeInt(length) > (oend - op) - LASTLITERALS then
      goto _output_error;

    prefixLen := NativeUInt(op - lowPrefix);
    if (offset = 0) or (offset > prefixLen + dictSize) then
      goto _output_error;

    if offset > prefixLen then
    begin
      { match starts inside the external dictionary }
      k := offset - prefixLen;          { bytes before lowPrefix }
      if length <= k then
      begin
        Move((dictEnd - k)^, op^, length);
        Inc(op, length);
      end
      else
      begin
        Move((dictEnd - k)^, op^, k);
        Inc(op, k);
        restSize := length - k;
        if restSize > NativeUInt(op - lowPrefix) then
        begin
          { overlapping copy from the start of the prefix }
          match := lowPrefix;
          cpy := op + restSize;
          while op < cpy do
          begin
            op^ := match^;
            Inc(op);
            Inc(match);
          end;
        end
        else
        begin
          Move(lowPrefix^, op^, restSize);
          Inc(op, restSize);
        end;
      end;
      Continue;
    end;

    { match inside prefix / current block }
    match := op - offset;
    cpy := op + length;
    if offset >= length then
    begin
      Move(match^, op^, length);
      op := cpy;
    end
    else if offset >= 8 then
    begin
      while op + 8 <= cpy do
      begin
        PU64(op)^ := PU64(match)^;
        Inc(op, 8);
        Inc(match, 8);
      end;
      while op < cpy do
      begin
        op^ := match^;
        Inc(op);
        Inc(match);
      end;
    end
    else
    begin
      while op < cpy do
      begin
        op^ := match^;
        Inc(op);
        Inc(match);
      end;
    end;
  end;

  Result := Integer(op - dst);
  Exit;

_output_error:
  Result := -Integer(ip - src) - 1;
end;

function LZ4_decompress_safe(src, dst: Pointer; compressedSize, dstCapacity: Integer): Integer;
begin
  Result := DecompressGeneric(src, dst, compressedSize, dstCapacity, dst, nil, 0);
end;

function LZ4_decompress_safe_usingDict(src, dst: Pointer; compressedSize, dstCapacity: Integer;
  dictStart: Pointer; dictSize: Integer): Integer;
begin
  if dictSize <= 0 then
    Result := DecompressGeneric(src, dst, compressedSize, dstCapacity, dst, nil, 0)
  else if PByte(dictStart) + dictSize = PByte(dst) then
    Result := DecompressGeneric(src, dst, compressedSize, dstCapacity,
      PByte(dst) - dictSize, nil, 0)
  else
    Result := DecompressGeneric(src, dst, compressedSize, dstCapacity,
      dst, dictStart, NativeUInt(dictSize));
end;

function LZ4_createStreamDecode: PLZ4_streamDecode_t;
begin
  Result := AllocMem(SizeOf(LZ4_streamDecode_t));
end;

function LZ4_freeStreamDecode(stream: PLZ4_streamDecode_t): Integer;
begin
  if stream <> nil then
    FreeMem(stream);
  Result := 0;
end;

function LZ4_setStreamDecode(stream: PLZ4_streamDecode_t; dictionary: Pointer; dictSize: Integer): Integer;
begin
  stream.prefixSize := NativeUInt(dictSize);
  if dictSize <> 0 then
    stream.prefixEnd := PByte(dictionary) + dictSize
  else
    stream.prefixEnd := dictionary;
  stream.externalDict := nil;
  stream.extDictSize := 0;
  Result := 1;
end;

function LZ4_decompress_safe_continue(stream: PLZ4_streamDecode_t; src, dst: Pointer;
  compressedSize, dstCapacity: Integer): Integer;
begin
  if stream.prefixSize = 0 then
  begin
    { first call, no dictionary yet }
    Result := DecompressGeneric(src, dst, compressedSize, dstCapacity, dst, nil, 0);
    if Result <= 0 then
      Exit;
    stream.prefixSize := NativeUInt(Result);
    stream.prefixEnd := PByte(dst) + Result;
  end
  else if stream.prefixEnd = PByte(dst) then
  begin
    { rolling the current segment }
    if (stream.prefixSize >= KB64 - 1) or (stream.extDictSize = 0) then
      Result := DecompressGeneric(src, dst, compressedSize, dstCapacity,
        PByte(dst) - stream.prefixSize, nil, 0)
    else
      Result := DecompressGeneric(src, dst, compressedSize, dstCapacity,
        PByte(dst) - stream.prefixSize, stream.externalDict, stream.extDictSize);
    if Result <= 0 then
      Exit;
    Inc(stream.prefixSize, NativeUInt(Result));
    Inc(stream.prefixEnd, Result);
  end
  else
  begin
    { buffer wraps around, or switching to another buffer: prefix -> extDict }
    stream.extDictSize := stream.prefixSize;
    stream.externalDict := stream.prefixEnd - stream.extDictSize;
    Result := DecompressGeneric(src, dst, compressedSize, dstCapacity,
      dst, stream.externalDict, stream.extDictSize);
    if Result <= 0 then
      Exit;
    stream.prefixSize := NativeUInt(Result);
    stream.prefixEnd := PByte(dst) + Result;
  end;
end;

{ ============================================================================
  HC : hashing, init, encoding
  ============================================================================ }

function GetCLevelParams(cLevel: Integer): TCParams;
begin
  if cLevel < 1 then
    cLevel := LZ4HC_CLEVEL_DEFAULT;
  if cLevel > LZ4HC_CLEVEL_MAX then
    cLevel := LZ4HC_CLEVEL_MAX;
  Result := k_clTable[cLevel];
end;

function HashPtrHC(p: PByte): Cardinal; inline;
begin
  Result := Cardinal(Read32(p) * PRIME32) shr (32 - LZ4HC_HASH_LOG);
end;

function MidHash4Ptr(p: PByte): Cardinal; inline;
begin
  Result := Cardinal(Read32(p) * PRIME32) shr (32 - LZ4MID_HASHLOG);
end;

{ hashes the lower 56 bits (little endian read) }
function MidHash8Ptr(p: PByte): Cardinal; inline;
begin
  Result := Cardinal(((Read64(p) shl 8) * PRIME_MID7) shr (64 - LZ4MID_HASHLOG));
end;

procedure ClearTables(var hc: LZ4_streamHC_t);
begin
  FillChar(hc.hashTable, SizeOf(hc.hashTable), 0);
  FillChar(hc.chainTable, SizeOf(hc.chainTable), $FF);
end;

procedure InitInternal(var hc: LZ4_streamHC_t; start: PByte);
var
  bufferSize, newStartingOffset: NativeUInt;
begin
  bufferSize := NativeUInt(hc.EndPtr - hc.prefixStart);
  newStartingOffset := bufferSize + hc.dictLimit;
  if newStartingOffset > GB1 then
  begin
    ClearTables(hc);
    newStartingOffset := 0;
  end;
  Inc(newStartingOffset, KB64);
  hc.nextToUpdate := Cardinal(newStartingOffset);
  hc.prefixStart := start;
  hc.EndPtr := start;
  hc.dictStart := start;
  hc.dictLimit := Cardinal(newStartingOffset);
  hc.lowLimit := Cardinal(newStartingOffset);
end;

{ LZ4HC_encodeSequence : 0 = ok, 1 = output buffer too small }
function EncodeSequence(var ip, op, anchor: PByte; matchLength, offset: Integer;
  limit: TLimit; oend: PByte): Integer;
var
  token: PByte;
  length, len: NativeUInt;
begin
  token := op;
  Inc(op);

  { literal length }
  length := NativeUInt(ip - anchor);
  if (limit <> notLimited) and
     (NativeInt(length div 255 + length + (2 + 1 + LASTLITERALS)) > oend - op) then
    Exit(1);
  if length >= RUN_MASK then
  begin
    len := length - RUN_MASK;
    token^ := RUN_MASK shl ML_BITS;
    while len >= 255 do
    begin
      op^ := 255;
      Inc(op);
      Dec(len, 255);
    end;
    op^ := Byte(len);
    Inc(op);
  end
  else
    token^ := Byte(length shl ML_BITS);

  { literals }
  Move(anchor^, op^, length);
  Inc(op, length);

  { offset }
  WriteLE16(op, Word(offset));
  Inc(op, 2);

  { match length }
  length := NativeUInt(matchLength - MINMATCH);
  if (limit <> notLimited) and
     (NativeInt(length div 255 + (1 + LASTLITERALS)) > oend - op) then
    Exit(1);
  if length >= ML_MASK then
  begin
    token^ := token^ + ML_MASK;
    Dec(length, ML_MASK);
    while length >= 510 do
    begin
      op[0] := 255;
      op[1] := 255;
      Inc(op, 2);
      Dec(length, 510);
    end;
    if length >= 255 then
    begin
      Dec(length, 255);
      op^ := 255;
      Inc(op);
    end;
    op^ := Byte(length);
    Inc(op);
  end
  else
    token^ := token^ + Byte(length);

  Inc(ip, matchLength);
  anchor := ip;
  Result := 0;
end;

{ Writes the final literal run. Returns False if it does not fit (limited). }
function EncodeLastLiterals(var op: PByte; anchor, iend, oend: PByte; limit: TLimit): Boolean;
var
  lastRunSize, llAdd, acc: NativeUInt;
begin
  lastRunSize := NativeUInt(iend - anchor);
  llAdd := (lastRunSize + 255 - RUN_MASK) div 255;
  if (limit <> notLimited) and (NativeInt(1 + llAdd + lastRunSize) > oend - op) then
    Exit(False);
  if lastRunSize >= RUN_MASK then
  begin
    acc := lastRunSize - RUN_MASK;
    op^ := RUN_MASK shl ML_BITS;
    Inc(op);
    while acc >= 255 do
    begin
      op^ := 255;
      Inc(op);
      Dec(acc, 255);
    end;
    op^ := Byte(acc);
    Inc(op);
  end
  else
  begin
    op^ := Byte(lastRunSize shl ML_BITS);
    Inc(op);
  end;
  Move(anchor^, op^, lastRunSize);
  Inc(op, lastRunSize);
  Result := True;
end;

{ ============================================================================
  Mid compression (levels 1..2)
  ============================================================================ }

procedure MidFillHTable(var cctx: LZ4_streamHC_t; dict: PByte; size: NativeUInt);
var
  hash4Table, hash8Table: PU32;
  prefixPtr: PByte;
  prefixIdx, target, idx: Cardinal;
begin
  hash4Table := @cctx.hashTable[0];
  hash8Table := @cctx.hashTable[LZ4MID_HASHTABLESIZE];
  prefixPtr := dict;
  prefixIdx := cctx.dictLimit;
  target := Cardinal(prefixIdx + Cardinal(size) - LZ4MID_HASHSIZE);
  idx := cctx.nextToUpdate;
  if size <= LZ4MID_HASHSIZE then
    Exit;

  while idx < target do
  begin
    hash4Table[MidHash4Ptr(prefixPtr + Cardinal(idx - prefixIdx))] := idx;
    hash8Table[MidHash8Ptr(prefixPtr + Cardinal(idx + 1 - prefixIdx))] := idx + 1;
    Inc(idx, 3);
  end;

  if size > 32 * 1024 + LZ4MID_HASHSIZE then
    idx := target - 32 * 1024
  else
    idx := cctx.nextToUpdate;
  while idx < target do
  begin
    hash8Table[MidHash8Ptr(prefixPtr + Cardinal(idx - prefixIdx))] := idx;
    Inc(idx);
  end;

  cctx.nextToUpdate := target;
end;

function MinNU(a, b: NativeUInt): NativeUInt; inline;
begin
  if a < b then
    Result := a
  else
    Result := b;
end;

function MidCompress(var ctx: LZ4_streamHC_t; src, dst: PByte; var srcSize: Integer;
  maxOutputSize: Integer; limit: TLimit): Integer;
label
  _encode, _last_literals;
var
  hash4Table, hash8Table: PU32;
  ip, anchor, iend, mfLimitPtr, matchlimit, ilimit, op, oend: PByte;
  prefixPtr, dictStart, matchPtr, m2Ptr: PByte;
  prefixIdx, ilimitIdx, dictIdx, ipIndex: Cardinal;
  h8, pos8, h4, pos4, m2Distance, endMatchIdx, pos_m2: Cardinal;
  matchLength, matchDistance, ml2: Cardinal;
  safeLen: NativeUInt;
begin
  hash4Table := @ctx.hashTable[0];
  hash8Table := @ctx.hashTable[LZ4MID_HASHTABLESIZE];
  ip := src;
  anchor := ip;
  iend := ip + srcSize;
  mfLimitPtr := iend - MFLIMIT;
  matchlimit := iend - LASTLITERALS;
  ilimit := iend - LZ4MID_HASHSIZE;
  op := dst;
  oend := op + maxOutputSize;

  prefixPtr := ctx.prefixStart;
  prefixIdx := ctx.dictLimit;
  ilimitIdx := Cardinal(NativeUInt(ilimit - prefixPtr)) + prefixIdx;
  dictStart := ctx.dictStart;
  dictIdx := ctx.lowLimit;
  matchLength := 0;
  matchDistance := 0;

  if srcSize < 0 then Exit(0);
  if maxOutputSize < 0 then Exit(0);
  if srcSize > LZ4_MAX_INPUT_SIZE then Exit(0);
  if srcSize < LZ4_minLength then
    goto _last_literals;

  while ip <= mfLimitPtr do
  begin
    ipIndex := Cardinal(NativeUInt(ip - prefixPtr)) + prefixIdx;

    { search long match }
    h8 := MidHash8Ptr(ip);
    pos8 := hash8Table[h8];
    hash8Table[h8] := ipIndex;
    if Cardinal(ipIndex - pos8) <= LZ4_DISTANCE_MAX then
    begin
      if pos8 >= prefixIdx then
      begin
        matchPtr := prefixPtr + Cardinal(pos8 - prefixIdx);
        matchLength := LZ4_count(ip, matchPtr, matchlimit);
        if matchLength >= MINMATCH then
        begin
          matchDistance := Cardinal(ipIndex - pos8);
          goto _encode;
        end;
      end
      else if pos8 >= dictIdx then
      begin
        matchPtr := dictStart + Cardinal(pos8 - dictIdx);
        safeLen := MinNU(Cardinal(prefixIdx - pos8), NativeUInt(matchlimit - ip));
        matchLength := LZ4_count(ip, matchPtr, ip + safeLen);
        if matchLength >= MINMATCH then
        begin
          matchDistance := Cardinal(ipIndex - pos8);
          goto _encode;
        end;
      end;
    end;

    { search short match }
    h4 := MidHash4Ptr(ip);
    pos4 := hash4Table[h4];
    hash4Table[h4] := ipIndex;
    if Cardinal(ipIndex - pos4) <= LZ4_DISTANCE_MAX then
    begin
      if pos4 >= prefixIdx then
      begin
        matchPtr := prefixPtr + Cardinal(pos4 - prefixIdx);
        matchLength := LZ4_count(ip, matchPtr, matchlimit);
        if matchLength >= MINMATCH then
        begin
          { short match found, check ip+1 for a longer one }
          h8 := MidHash8Ptr(ip + 1);
          pos8 := hash8Table[h8];
          m2Distance := Cardinal(ipIndex + 1 - pos8);
          matchDistance := Cardinal(ipIndex - pos4);
          if (m2Distance <= LZ4_DISTANCE_MAX) and (pos8 >= prefixIdx) and (ip < mfLimitPtr) then
          begin
            m2Ptr := prefixPtr + Cardinal(pos8 - prefixIdx);
            ml2 := LZ4_count(ip + 1, m2Ptr, matchlimit);
            if ml2 > matchLength then
            begin
              hash8Table[h8] := ipIndex + 1;
              Inc(ip);
              matchLength := ml2;
              matchDistance := m2Distance;
            end;
          end;
          goto _encode;
        end;
      end
      else if pos4 >= dictIdx then
      begin
        matchPtr := dictStart + Cardinal(pos4 - dictIdx);
        safeLen := MinNU(Cardinal(prefixIdx - pos4), NativeUInt(matchlimit - ip));
        matchLength := LZ4_count(ip, matchPtr, ip + safeLen);
        if matchLength >= MINMATCH then
        begin
          matchDistance := Cardinal(ipIndex - pos4);
          goto _encode;
        end;
      end;
    end;

    { no match found }
    Inc(ip, 1 + (NativeUInt(ip - anchor) shr 9));
    Continue;

_encode:
    { catch back }
    while (ip > anchor) and (Cardinal(NativeUInt(ip - prefixPtr)) > matchDistance) and
          (ip[-1] = ip[-Integer(matchDistance) - 1]) do
    begin
      Dec(ip);
      Inc(matchLength);
    end;

    { fill table with beginning of match }
    hash8Table[MidHash8Ptr(ip + 1)] := ipIndex + 1;
    hash8Table[MidHash8Ptr(ip + 2)] := ipIndex + 2;
    hash4Table[MidHash4Ptr(ip + 1)] := ipIndex + 1;

    if EncodeSequence(ip, op, anchor, Integer(matchLength), Integer(matchDistance), limit, oend) <> 0 then
      Exit(0);

    { fill table with end of match }
    endMatchIdx := Cardinal(NativeUInt(ip - prefixPtr)) + prefixIdx;
    pos_m2 := endMatchIdx - 2;
    if pos_m2 < ilimitIdx then
    begin
      if (ip - prefixPtr) > 5 then
        hash8Table[MidHash8Ptr(ip - 5)] := endMatchIdx - 5;
      hash8Table[MidHash8Ptr(ip - 3)] := endMatchIdx - 3;
      hash8Table[MidHash8Ptr(ip - 2)] := endMatchIdx - 2;
      hash4Table[MidHash4Ptr(ip - 2)] := endMatchIdx - 2;
      hash4Table[MidHash4Ptr(ip - 1)] := endMatchIdx - 1;
    end;
  end;

_last_literals:
  if not EncodeLastLiterals(op, anchor, iend, oend, limit) then
    Exit(0);
  srcSize := Integer(iend - src);
  Result := Integer(op - dst);
end;

{ ============================================================================
  HC compression : search
  ============================================================================ }

{ update chains up to ip (excluded) }
procedure HCInsert(var hc: LZ4_streamHC_t; ip: PByte);
var
  prefixPtr: PByte;
  prefixIdx, target, idx, h, delta: Cardinal;
begin
  prefixPtr := hc.prefixStart;
  prefixIdx := hc.dictLimit;
  target := Cardinal(NativeUInt(ip - prefixPtr)) + prefixIdx;
  idx := hc.nextToUpdate;
  while idx < target do
  begin
    h := HashPtrHC(prefixPtr + Cardinal(idx - prefixIdx));
    delta := Cardinal(idx - hc.hashTable[h]);
    if delta > LZ4_DISTANCE_MAX then
      delta := LZ4_DISTANCE_MAX;
    hc.chainTable[Word(idx)] := Word(delta);
    hc.hashTable[h] := idx;
    Inc(idx);
  end;
  hc.nextToUpdate := target;
end;

{ negative value : nb of common bytes before ip/match }
function CountBack(ip, match, iMin, mMin: PByte): Integer;
var
  back, minv: Integer;
  v: Cardinal;
begin
  back := 0;
  minv := Integer(iMin - ip);
  if Integer(mMin - match) > minv then
    minv := Integer(mMin - match);
  while (back - minv) > 3 do
  begin
    v := Read32(ip + back - 4) xor Read32(match + back - 4);
    if v <> 0 then
      Exit(back - Integer(NbCommonBytes32Rev(v)));
    Dec(back, 4);
  end;
  while (back > minv) and (ip[back - 1] = match[back - 1]) do
    Dec(back);
  Result := back;
end;

function RotatePattern(rotate: NativeUInt; pattern: Cardinal): Cardinal;
var
  bits: Cardinal;
begin
  bits := Cardinal(rotate and 3) shl 3;
  if bits = 0 then
    Exit(pattern);
  Result := Cardinal(pattern shl bits) or (pattern shr (32 - bits));
end;

{ pattern32 must be a sample of a repetitive pattern of length 1, 2 or 4 }
function CountPattern(ip, iEnd: PByte; pattern32: Cardinal): Cardinal;
var
  iStart: PByte;
  pattern, diff, patternByte: UInt64;
begin
  iStart := ip;
  pattern := UInt64(pattern32) or (UInt64(pattern32) shl 32);
  while ip < iEnd - 7 do
  begin
    diff := Read64(ip) xor pattern;
    if diff = 0 then
    begin
      Inc(ip, 8);
      Continue;
    end;
    Inc(ip, NbCommonBytes64(diff));
    Exit(Cardinal(ip - iStart));
  end;
  patternByte := pattern;
  while (ip < iEnd) and (ip^ = Byte(patternByte)) do
  begin
    Inc(ip);
    patternByte := patternByte shr 8;
  end;
  Result := Cardinal(ip - iStart);
end;

function ReverseCountPattern(ip, iLow: PByte; pattern: Cardinal): Cardinal;
var
  iStart: PByte;
  k: Integer;
begin
  iStart := ip;
  while ip >= iLow + 4 do
  begin
    if Read32(ip - 4) <> pattern then
      Break;
    Dec(ip, 4);
  end;
  k := 3;
  while (ip > iLow) and (k >= 0) do
  begin
    if ip[-1] <> Byte(pattern shr (8 * k)) then
      Break;
    Dec(ip);
    Dec(k);
  end;
  Result := Cardinal(iStart - ip);
end;

{ true if the match index is not within the last 3 bytes of the dictionary }
function ProtectDictEnd(dictLimit, matchIndex: Cardinal): Boolean; inline;
begin
  Result := Cardinal(Cardinal(dictLimit - 1) - matchIndex) >= 3;
end;

function InsertAndGetWiderMatch(var hc: LZ4_streamHC_t; ip, iLowLimit, iHighLimit: PByte;
  longest, maxNbAttempts: Integer; patternAnalysis, chainSwap, favorDecSpeed: Boolean): TMatch;
var
  prefixPtr, dictStart, dictEnd, matchPtr, vLimit, iLimit, lowestMatchPtr: PByte;
  prefixIdx, ipIndex, lowestMatchIndex, dictIdx, matchIndex, matchChainPos: Cardinal;
  pattern, distNextMatch, matchCandidateIdx, candidateDist, distanceToNextMatch: Cardinal;
  newMatchIndex, distToNextPattern, rotatedPattern, limitIdx: Cardinal;
  withinStartDistance, extDict: Boolean;
  lookBackLength, nbAttempts, offset, sBack, matchLength, back: Integer;
  kTrigger, endPos, step, accel, pos: Integer;
  repState: TRepeatState;
  srcPatternLength, forwardPatternLength, backLength, currentSegmentLength, maxML: NativeUInt;
begin
  prefixPtr := hc.prefixStart;
  prefixIdx := hc.dictLimit;
  ipIndex := Cardinal(NativeUInt(ip - prefixPtr)) + prefixIdx;
  withinStartDistance := Cardinal(hc.lowLimit + (LZ4_DISTANCE_MAX + 1)) > ipIndex;
  if withinStartDistance then
    lowestMatchIndex := hc.lowLimit
  else
    lowestMatchIndex := Cardinal(ipIndex - LZ4_DISTANCE_MAX);
  dictStart := hc.dictStart;
  dictIdx := hc.lowLimit;
  dictEnd := dictStart + Cardinal(prefixIdx - dictIdx);
  lookBackLength := Integer(ip - iLowLimit);
  nbAttempts := maxNbAttempts;
  matchChainPos := 0;
  pattern := Read32(ip);
  repState := rep_untested;
  srcPatternLength := 0;
  offset := 0;
  sBack := 0;

  { first match }
  HCInsert(hc, ip);
  matchIndex := hc.hashTable[HashPtrHC(ip)];

  while (matchIndex >= lowestMatchIndex) and (nbAttempts > 0) do
  begin
    matchLength := 0;
    Dec(nbAttempts);
    if favorDecSpeed and (Cardinal(ipIndex - matchIndex) < 8) then
    begin
      { intentionally skip matches with offset < 8 }
    end
    else if matchIndex >= prefixIdx then
    begin
      { within current prefix }
      matchPtr := prefixPtr + Cardinal(matchIndex - prefixIdx);
      if Read16(iLowLimit + longest - 1) = Read16(matchPtr - lookBackLength + longest - 1) then
        if Read32(matchPtr) = pattern then
        begin
          if lookBackLength <> 0 then
            back := CountBack(ip, matchPtr, iLowLimit, prefixPtr)
          else
            back := 0;
          matchLength := MINMATCH + Integer(LZ4_count(ip + MINMATCH, matchPtr + MINMATCH, iHighLimit));
          Dec(matchLength, back);
          if matchLength > longest then
          begin
            longest := matchLength;
            offset := Integer(Cardinal(ipIndex - matchIndex));
            sBack := back;
          end;
        end;
    end
    else
    begin
      { lowestMatchIndex <= matchIndex < dictLimit : within ext dict }
      matchPtr := dictStart + Cardinal(matchIndex - dictIdx);
      if (matchIndex <= Cardinal(prefixIdx - 4)) and (Read32(matchPtr) = pattern) then
      begin
        vLimit := ip + Cardinal(prefixIdx - matchIndex);
        if vLimit > iHighLimit then
          vLimit := iHighLimit;
        matchLength := Integer(LZ4_count(ip + MINMATCH, matchPtr + MINMATCH, vLimit)) + MINMATCH;
        if (ip + matchLength = vLimit) and (vLimit < iHighLimit) then
          Inc(matchLength, Integer(LZ4_count(ip + matchLength, prefixPtr, iHighLimit)));
        if lookBackLength <> 0 then
          back := CountBack(ip, matchPtr, iLowLimit, dictStart)
        else
          back := 0;
        Dec(matchLength, back);
        if matchLength > longest then
        begin
          longest := matchLength;
          offset := Integer(Cardinal(ipIndex - matchIndex));
          sBack := back;
        end;
      end;
    end;

    if chainSwap and (matchLength = longest) then
    begin
      { better match => select a better chain }
      if Cardinal(matchIndex + Cardinal(longest)) <= ipIndex then
      begin
        kTrigger := 4;
        distanceToNextMatch := 1;
        endPos := longest - MINMATCH + 1;
        step := 1;
        accel := 1 shl kTrigger;
        pos := 0;
        while pos < endPos do
        begin
          candidateDist := hc.chainTable[Word(matchIndex + Cardinal(pos))];
          step := accel shr kTrigger;
          Inc(accel);
          if candidateDist > distanceToNextMatch then
          begin
            distanceToNextMatch := candidateDist;
            matchChainPos := Cardinal(pos);
            accel := 1 shl kTrigger;
          end;
          Inc(pos, step);
        end;
        if distanceToNextMatch > 1 then
        begin
          if distanceToNextMatch > matchIndex then
            Break;   { avoid overflow }
          Dec(matchIndex, distanceToNextMatch);
          Continue;
        end;
      end;
    end;

    distNextMatch := hc.chainTable[Word(matchIndex)];
    if patternAnalysis and (distNextMatch = 1) and (matchChainPos = 0) then
    begin
      matchCandidateIdx := Cardinal(matchIndex - 1);
      { may be a repeated pattern }
      if repState = rep_untested then
      begin
        if ((pattern and $FFFF) = (pattern shr 16)) and ((pattern and $FF) = (pattern shr 24)) then
        begin
          repState := rep_confirmed;
          srcPatternLength := CountPattern(ip + 4, iHighLimit, pattern) + 4;
        end
        else
          repState := rep_not;
      end;
      if (repState = rep_confirmed) and (matchCandidateIdx >= lowestMatchIndex) and
         ProtectDictEnd(prefixIdx, matchCandidateIdx) then
      begin
        extDict := matchCandidateIdx < prefixIdx;
        if extDict then
          matchPtr := dictStart + Cardinal(matchCandidateIdx - dictIdx)
        else
          matchPtr := prefixPtr + Cardinal(matchCandidateIdx - prefixIdx);
        if Read32(matchPtr) = pattern then
        begin
          { good candidate }
          if extDict then
            iLimit := dictEnd
          else
            iLimit := iHighLimit;
          forwardPatternLength := CountPattern(matchPtr + 4, iLimit, pattern) + 4;
          if extDict and (matchPtr + forwardPatternLength = iLimit) then
          begin
            rotatedPattern := RotatePattern(forwardPatternLength, pattern);
            Inc(forwardPatternLength, CountPattern(prefixPtr, iHighLimit, rotatedPattern));
          end;

          if extDict then
            lowestMatchPtr := dictStart
          else
            lowestMatchPtr := prefixPtr;
          backLength := ReverseCountPattern(matchPtr, lowestMatchPtr, pattern);
          if (not extDict) and (matchPtr - backLength = prefixPtr) and (dictIdx < prefixIdx) then
          begin
            rotatedPattern := RotatePattern(NativeUInt(Cardinal(0) - Cardinal(backLength)), pattern);
            Inc(backLength, ReverseCountPattern(dictEnd, dictStart, rotatedPattern));
          end;
          { limit backLength not to go further than lowestMatchIndex }
          limitIdx := Cardinal(matchCandidateIdx - Cardinal(backLength));
          if limitIdx < lowestMatchIndex then
            limitIdx := lowestMatchIndex;
          backLength := Cardinal(matchCandidateIdx - limitIdx);
          currentSegmentLength := backLength + forwardPatternLength;

          if (currentSegmentLength >= srcPatternLength) and
             (forwardPatternLength <= srcPatternLength) then
          begin
            { best position, full pattern, might be followed by more match }
            newMatchIndex := Cardinal(matchCandidateIdx + Cardinal(forwardPatternLength) -
              Cardinal(srcPatternLength));
            if ProtectDictEnd(prefixIdx, newMatchIndex) then
              matchIndex := newMatchIndex
            else
              matchIndex := prefixIdx;   { can only happen if started in the prefix }
          end
          else
          begin
            { farthest position in current segment }
            newMatchIndex := Cardinal(matchCandidateIdx - Cardinal(backLength));
            if not ProtectDictEnd(prefixIdx, newMatchIndex) then
              matchIndex := prefixIdx
            else
            begin
              matchIndex := newMatchIndex;
              if lookBackLength = 0 then
              begin
                { no back possible }
                maxML := MinNU(currentSegmentLength, srcPatternLength);
                if NativeUInt(longest) < maxML then
                begin
                  if Cardinal(ipIndex - matchIndex) > LZ4_DISTANCE_MAX then
                    Break;
                  longest := Integer(maxML);
                  offset := Integer(Cardinal(ipIndex - matchIndex));
                end;
                distToNextPattern := hc.chainTable[Word(matchIndex)];
                if distToNextPattern > matchIndex then
                  Break;   { avoid overflow }
                Dec(matchIndex, distToNextPattern);
              end;
            end;
          end;
          Continue;
        end;
      end;
    end;

    { follow current chain }
    Dec(matchIndex, hc.chainTable[Word(matchIndex + matchChainPos)]);
  end;

  Result.len := longest;
  Result.off := offset;
  Result.back := sBack;
end;

function InsertAndFindBestMatch(var hc: LZ4_streamHC_t; ip, iLimit: PByte;
  maxNbAttempts: Integer; patternAnalysis: Boolean): TMatch; inline;
begin
  Result := InsertAndGetWiderMatch(hc, ip, ip, iLimit, MINMATCH - 1, maxNbAttempts,
    patternAnalysis, False, False);
end;

{ ============================================================================
  HC compression : hash chain parser (levels 3..9)
  ============================================================================ }

function CompressHashChain(var ctx: LZ4_streamHC_t; source, dest: PByte; var srcSize: Integer;
  maxOutputSize, maxNbAttempts: Integer; limit: TLimit): Integer;
label
  _Search2, _Search3, _last_literals;
var
  inputSize, correction, new_ml: Integer;
  patternAnalysis: Boolean;
  ip, anchor, iend, mfLimitPtr, matchlimit, op, oend: PByte;
  start0, start2, start3: PByte;
  m0, m1, m2, m3: TMatch;
begin
  inputSize := srcSize;
  patternAnalysis := maxNbAttempts > 128;   { levels 9+ }
  ip := source;
  anchor := ip;
  iend := ip + inputSize;
  mfLimitPtr := iend - MFLIMIT;
  matchlimit := iend - LASTLITERALS;
  op := dest;
  oend := op + maxOutputSize;
  start0 := nil;
  start2 := nil;
  start3 := nil;

  srcSize := 0;
  if inputSize < LZ4_minLength then
    goto _last_literals;

  while ip <= mfLimitPtr do
  begin
    m1 := InsertAndFindBestMatch(ctx, ip, matchlimit, maxNbAttempts, patternAnalysis);
    if m1.len < MINMATCH then
    begin
      Inc(ip);
      Continue;
    end;

    { saved, in case we would skip too much }
    start0 := ip;
    m0 := m1;

_Search2:
    if ip + m1.len <= mfLimitPtr then
    begin
      start2 := ip + m1.len - 2;
      m2 := InsertAndGetWiderMatch(ctx, start2, ip, matchlimit, m1.len, maxNbAttempts,
        patternAnalysis, False, False);
      start2 := start2 + m2.back;
    end
    else
      m2 := NoMatch;

    if m2.len <= m1.len then
    begin
      { no better match => encode ML1 immediately }
      if EncodeSequence(ip, op, anchor, m1.len, m1.off, limit, oend) <> 0 then
        Exit(0);
      Continue;
    end;

    if start0 < ip then
      { first match was skipped at least once }
      if start2 < ip + m0.len then
      begin
        { squeezing ML1 between ML0 (original ML1) and ML2 }
        ip := start0;
        m1 := m0;
      end;

    { here, start0 = ip }
    if (start2 - ip) < 3 then
    begin
      { first match too small : removed }
      ip := start2;
      m1 := m2;
      goto _Search2;
    end;

_Search3:
    if (start2 - ip) < OPTIMAL_ML then
    begin
      new_ml := m1.len;
      if new_ml > OPTIMAL_ML then
        new_ml := OPTIMAL_ML;
      if ip + new_ml > start2 + m2.len - MINMATCH then
        new_ml := Integer(start2 - ip) + m2.len - MINMATCH;
      correction := new_ml - Integer(start2 - ip);
      if correction > 0 then
      begin
        Inc(start2, correction);
        Dec(m2.len, correction);
      end;
    end;

    if start2 + m2.len <= mfLimitPtr then
    begin
      start3 := start2 + m2.len - 3;
      m3 := InsertAndGetWiderMatch(ctx, start3, start2, matchlimit, m2.len, maxNbAttempts,
        patternAnalysis, False, False);
      start3 := start3 + m3.back;
    end
    else
      m3 := NoMatch;

    if m3.len <= m2.len then
    begin
      { no better match => encode ML1 and ML2 }
      if start2 < ip + m1.len then
        m1.len := Integer(start2 - ip);
      if EncodeSequence(ip, op, anchor, m1.len, m1.off, limit, oend) <> 0 then
        Exit(0);
      ip := start2;
      if EncodeSequence(ip, op, anchor, m2.len, m2.off, limit, oend) <> 0 then
        Exit(0);
      Continue;
    end;

    if start3 < ip + m1.len + 3 then
    begin
      { not enough space for match 2 : remove it }
      if start3 >= ip + m1.len then
      begin
        { can write Seq1 immediately ==> Seq2 is removed, so Seq3 becomes Seq1 }
        if start2 < ip + m1.len then
        begin
          correction := Integer(ip + m1.len - start2);
          Inc(start2, correction);
          Dec(m2.len, correction);
          if m2.len < MINMATCH then
          begin
            start2 := start3;
            m2 := m3;
          end;
        end;

        if EncodeSequence(ip, op, anchor, m1.len, m1.off, limit, oend) <> 0 then
          Exit(0);
        ip := start3;
        m1 := m3;

        start0 := start2;
        m0 := m2;
        goto _Search2;
      end;

      start2 := start3;
      m2 := m3;
      goto _Search3;
    end;

    { OK, now we have 3 ascending matches; write the first one ML1 }
    if start2 < ip + m1.len then
    begin
      if (start2 - ip) < OPTIMAL_ML then
      begin
        if m1.len > OPTIMAL_ML then
          m1.len := OPTIMAL_ML;
        if ip + m1.len > start2 + m2.len - MINMATCH then
          m1.len := Integer(start2 - ip) + m2.len - MINMATCH;
        correction := m1.len - Integer(start2 - ip);
        if correction > 0 then
        begin
          Inc(start2, correction);
          Dec(m2.len, correction);
        end;
      end
      else
        m1.len := Integer(start2 - ip);
    end;
    if EncodeSequence(ip, op, anchor, m1.len, m1.off, limit, oend) <> 0 then
      Exit(0);

    { ML2 becomes ML1 }
    ip := start2;
    m1 := m2;

    { ML3 becomes ML2 }
    start2 := start3;
    m2 := m3;

    { let's find a new ML3 }
    goto _Search3;
  end;

_last_literals:
  if not EncodeLastLiterals(op, anchor, iend, oend, limit) then
    Exit(0);
  srcSize := Integer(iend - source);
  Result := Integer(op - dest);
end;

{ ============================================================================
  HC compression : optimal parser (levels 10..12)
  ============================================================================ }

function LiteralsPrice(litlen: Integer): Integer; inline;
begin
  Result := litlen;
  if litlen >= RUN_MASK then
    Inc(Result, 1 + (litlen - RUN_MASK) div 255);
end;

{ requires mlen >= MINMATCH }
function SequencePrice(litlen, mlen: Integer): Integer; inline;
begin
  Result := 1 + 2 + LiteralsPrice(litlen);   { token + 16-bit offset }
  if mlen >= ML_MASK + MINMATCH then
    Inc(Result, 1 + (mlen - (ML_MASK + MINMATCH)) div 255);
end;

function FindLongerMatch(var ctx: LZ4_streamHC_t; ip, iHighLimit: PByte;
  minLen, nbSearches: Integer; favorDecSpeed: Boolean): TMatch;
begin
  Result := InsertAndGetWiderMatch(ctx, ip, ip, iHighLimit, minLen, nbSearches,
    True, True, favorDecSpeed);
  if Result.len <= minLen then
  begin
    Result := NoMatch;
    Exit;
  end;
  if favorDecSpeed and (Result.len > 18) and (Result.len <= 36) then
    Result.len := 18;   { favor decompression speed (shortcut) }
end;

function CompressOptimal(var ctx: LZ4_streamHC_t; source, dst: PByte; var srcSize: Integer;
  dstCapacity, nbSearches: Integer; sufficient_len: NativeUInt; limit: TLimit;
  fullUpdate, favorDecSpeed: Boolean): Integer;
var
  opt: POptArray;
  ip, anchor, iend, mfLimitPtr, matchlimit, op, oend, curPtr: PByte;
  llen, best_mlen, best_off, cur, last_match_pos: Integer;
  rPos, mlen, addLit, baseLitlen, litlen, price, pos, matchML, ml, ll, offset: Integer;
  candidate_pos, selected_matchLength, selected_offset, next_matchLength, next_offset: Integer;
  firstMatch, newMatch: TMatch;
  immediate: Boolean;
begin
  GetMem(opt, SizeOf(TOptArray));
  try
    ip := source;
    anchor := ip;
    iend := ip + srcSize;
    mfLimitPtr := iend - MFLIMIT;
    matchlimit := iend - LASTLITERALS;
    op := dst;
    oend := op + dstCapacity;
    best_mlen := 0;
    best_off := 0;

    srcSize := 0;
    if sufficient_len >= LZ4_OPT_NUM then
      sufficient_len := LZ4_OPT_NUM - 1;

    while ip <= mfLimitPtr do
    begin
      llen := Integer(ip - anchor);

      firstMatch := FindLongerMatch(ctx, ip, matchlimit, MINMATCH - 1, nbSearches, favorDecSpeed);
      if firstMatch.len = 0 then
      begin
        Inc(ip);
        Continue;
      end;

      if NativeUInt(firstMatch.len) > sufficient_len then
      begin
        { good enough solution : immediate encoding }
        if EncodeSequence(ip, op, anchor, firstMatch.len, firstMatch.off, limit, oend) <> 0 then
          Exit(0);
        Continue;
      end;

      { set prices for first positions (literals) }
      for rPos := 0 to MINMATCH - 1 do
      begin
        opt[rPos].mlen := 1;
        opt[rPos].off := 0;
        opt[rPos].litlen := llen + rPos;
        opt[rPos].price := LiteralsPrice(llen + rPos);
      end;
      { set prices using initial match }
      for mlen := MINMATCH to firstMatch.len do
      begin
        opt[mlen].mlen := mlen;
        opt[mlen].off := firstMatch.off;
        opt[mlen].litlen := llen;
        opt[mlen].price := SequencePrice(llen, mlen);
      end;
      last_match_pos := firstMatch.len;
      for addLit := 1 to TRAILING_LITERALS do
      begin
        opt[last_match_pos + addLit].mlen := 1;
        opt[last_match_pos + addLit].off := 0;
        opt[last_match_pos + addLit].litlen := addLit;
        opt[last_match_pos + addLit].price := opt[last_match_pos].price + LiteralsPrice(addLit);
      end;

      { check further positions }
      immediate := False;
      cur := 0;
      while True do
      begin
        Inc(cur);
        if cur >= last_match_pos then
          Break;
        curPtr := ip + cur;
        if curPtr > mfLimitPtr then
          Break;

        if fullUpdate then
        begin
          { not useful to search here if next position has same (or lower) cost }
          if (opt[cur + 1].price <= opt[cur].price) and
             (opt[cur + MINMATCH].price < opt[cur].price + 3) then
            Continue;
        end
        else if opt[cur + 1].price <= opt[cur].price then
          Continue;

        if fullUpdate then
          newMatch := FindLongerMatch(ctx, curPtr, matchlimit, MINMATCH - 1, nbSearches, favorDecSpeed)
        else
          { only test matches of minimum length; slightly faster, but misses a few bytes }
          newMatch := FindLongerMatch(ctx, curPtr, matchlimit, last_match_pos - cur, nbSearches, favorDecSpeed);
        if newMatch.len = 0 then
          Continue;

        if (NativeUInt(newMatch.len) > sufficient_len) or (newMatch.len + cur >= LZ4_OPT_NUM) then
        begin
          { immediate encoding }
          best_mlen := newMatch.len;
          best_off := newMatch.off;
          last_match_pos := cur + 1;
          immediate := True;
          Break;
        end;

        { before match : set price with literals at beginning }
        baseLitlen := opt[cur].litlen;
        for litlen := 1 to MINMATCH - 1 do
        begin
          price := opt[cur].price - LiteralsPrice(baseLitlen) + LiteralsPrice(baseLitlen + litlen);
          pos := cur + litlen;
          if price < opt[pos].price then
          begin
            opt[pos].mlen := 1;
            opt[pos].off := 0;
            opt[pos].litlen := baseLitlen + litlen;
            opt[pos].price := price;
          end;
        end;

        { set prices using match at position = cur }
        matchML := newMatch.len;
        for ml := MINMATCH to matchML do
        begin
          pos := cur + ml;
          offset := newMatch.off;
          if opt[cur].mlen = 1 then
          begin
            ll := opt[cur].litlen;
            if cur > ll then
              price := opt[cur - ll].price
            else
              price := 0;
            Inc(price, SequencePrice(ll, ml));
          end
          else
          begin
            ll := 0;
            price := opt[cur].price + SequencePrice(0, ml);
          end;

          if (pos > last_match_pos + TRAILING_LITERALS) or
             (price <= opt[pos].price - Ord(favorDecSpeed)) then
          begin
            if (ml = matchML) and (last_match_pos < pos) then
              last_match_pos := pos;
            opt[pos].mlen := ml;
            opt[pos].off := offset;
            opt[pos].litlen := ll;
            opt[pos].price := price;
          end;
        end;

        { complete following positions with literals }
        for addLit := 1 to TRAILING_LITERALS do
        begin
          opt[last_match_pos + addLit].mlen := 1;
          opt[last_match_pos + addLit].off := 0;
          opt[last_match_pos + addLit].litlen := addLit;
          opt[last_match_pos + addLit].price := opt[last_match_pos].price + LiteralsPrice(addLit);
        end;
      end;

      if not immediate then
      begin
        best_mlen := opt[last_match_pos].mlen;
        best_off := opt[last_match_pos].off;
        cur := last_match_pos - best_mlen;
      end;

      { encode : reverse traversal, looking for shortest path }
      candidate_pos := cur;
      selected_matchLength := best_mlen;
      selected_offset := best_off;
      while True do
      begin
        next_matchLength := opt[candidate_pos].mlen;   { can be 1, means literal }
        next_offset := opt[candidate_pos].off;
        opt[candidate_pos].mlen := selected_matchLength;
        opt[candidate_pos].off := selected_offset;
        selected_matchLength := next_matchLength;
        selected_offset := next_offset;
        if next_matchLength > candidate_pos then
          Break;   { last match elected, first match to encode }
        Dec(candidate_pos, next_matchLength);
      end;

      { encode all recorded sequences in order }
      rPos := 0;
      while rPos < last_match_pos do
      begin
        ml := opt[rPos].mlen;
        offset := opt[rPos].off;
        if ml = 1 then
        begin
          { literal; can end up with several literals, skip them }
          Inc(ip);
          Inc(rPos);
          Continue;
        end;
        Inc(rPos, ml);
        if EncodeSequence(ip, op, anchor, ml, offset, limit, oend) <> 0 then
          Exit(0);
      end;
    end;

    if not EncodeLastLiterals(op, anchor, iend, oend, limit) then
      Exit(0);
    srcSize := Integer(iend - source);
    Result := Integer(op - dst);
  finally
    FreeMem(opt);
  end;
end;

{ ============================================================================
  HC compression : dispatch and streaming
  ============================================================================ }

function CompressGenericInternal(var ctx: LZ4_streamHC_t; src, dst: PByte; var srcSize: Integer;
  dstCapacity, cLevel: Integer; limit: TLimit): Integer;
var
  cParam: TCParams;
begin
  if Cardinal(srcSize) > Cardinal(LZ4_MAX_INPUT_SIZE) then
    Exit(0);   { too large or negative }
  if src = nil then
    src := dst;   { (nil, 0) : nothing is read; avoids nil - MFLIMIT wrap-around }

  Inc(ctx.EndPtr, srcSize);
  cParam := GetCLevelParams(cLevel);
  case cParam.strat of
    lz4mid:
      Result := MidCompress(ctx, src, dst, srcSize, dstCapacity, limit);
    lz4hc:
      Result := CompressHashChain(ctx, src, dst, srcSize, dstCapacity, cParam.nbSearches, limit);
  else
    Result := CompressOptimal(ctx, src, dst, srcSize, dstCapacity, cParam.nbSearches,
      cParam.targetLength, limit, cLevel >= LZ4HC_CLEVEL_MAX, ctx.favorDecSpeed <> 0);
  end;
  if Result <= 0 then
    ctx.dirty := 1;
end;

function LZ4_sizeofStateHC: Integer;
begin
  Result := SizeOf(LZ4_streamHC_t);
end;

function LZ4_initStreamHC(buffer: Pointer; size: NativeUInt): PLZ4_streamHC_t;
begin
  if (buffer = nil) or (size < SizeOf(LZ4_streamHC_t)) then
    Exit(nil);
  FillChar(buffer^, SizeOf(LZ4_streamHC_t), 0);
  Result := buffer;
  LZ4_setCompressionLevel(Result, LZ4HC_CLEVEL_DEFAULT);
end;

function LZ4_createStreamHC: PLZ4_streamHC_t;
begin
  Result := AllocMem(SizeOf(LZ4_streamHC_t));
  if Result <> nil then
    LZ4_setCompressionLevel(Result, LZ4HC_CLEVEL_DEFAULT);
end;

function LZ4_freeStreamHC(stream: PLZ4_streamHC_t): Integer;
begin
  if stream <> nil then
    FreeMem(stream);
  Result := 0;
end;

procedure LZ4_setCompressionLevel(stream: PLZ4_streamHC_t; compressionLevel: Integer);
begin
  if compressionLevel < 1 then
    compressionLevel := LZ4HC_CLEVEL_DEFAULT;
  if compressionLevel > LZ4HC_CLEVEL_MAX then
    compressionLevel := LZ4HC_CLEVEL_MAX;
  stream.compressionLevel := SmallInt(compressionLevel);
end;

procedure LZ4_favorDecompressionSpeed(stream: PLZ4_streamHC_t; favor: Integer);
begin
  stream.favorDecSpeed := Ord(favor <> 0);
end;

procedure LZ4_resetStreamHC(stream: PLZ4_streamHC_t; compressionLevel: Integer);
begin
  LZ4_initStreamHC(stream, SizeOf(LZ4_streamHC_t));
  LZ4_setCompressionLevel(stream, compressionLevel);
end;

procedure LZ4_resetStreamHC_fast(stream: PLZ4_streamHC_t; compressionLevel: Integer);
begin
  if stream.dirty <> 0 then
    LZ4_initStreamHC(stream, SizeOf(LZ4_streamHC_t))
  else
  begin
    stream.dictLimit := stream.dictLimit + Cardinal(NativeUInt(stream.EndPtr - stream.prefixStart));
    stream.prefixStart := nil;
    stream.EndPtr := nil;
  end;
  LZ4_setCompressionLevel(stream, compressionLevel);
end;

function LZ4_loadDictHC(stream: PLZ4_streamHC_t; dictionary: Pointer; dictSize: Integer): Integer;
var
  cLevel: Integer;
  cp: TCParams;
  dict: PByte;
begin
  dict := dictionary;
  if dictSize > KB64 then
  begin
    Inc(dict, dictSize - KB64);
    dictSize := KB64;
  end;
  { need a full initialization, there are bad side-effects when using resetFast() }
  cLevel := stream.compressionLevel;
  LZ4_initStreamHC(stream, SizeOf(LZ4_streamHC_t));
  LZ4_setCompressionLevel(stream, cLevel);
  cp := GetCLevelParams(cLevel);

  InitInternal(stream^, dict);
  stream.EndPtr := dict + dictSize;
  if cp.strat = lz4mid then
    MidFillHTable(stream^, dict, NativeUInt(dictSize))
  else if dictSize >= LZ4HC_HASHSIZE then
    HCInsert(stream^, stream.EndPtr - 3);
  Result := dictSize;
end;

procedure SetExternalDict(var ctx: LZ4_streamHC_t; newBlock: PByte);
begin
  if (ctx.EndPtr >= ctx.prefixStart + 4) and
     (GetCLevelParams(ctx.compressionLevel).strat <> lz4mid) then
    HCInsert(ctx, ctx.EndPtr - 3);   { referencing remaining dictionary content }

  { only one memory segment for extDict, so any previous extDict is lost here }
  ctx.lowLimit := ctx.dictLimit;
  ctx.dictStart := ctx.prefixStart;
  ctx.dictLimit := ctx.dictLimit + Cardinal(NativeUInt(ctx.EndPtr - ctx.prefixStart));
  ctx.prefixStart := newBlock;
  ctx.EndPtr := newBlock;
  ctx.nextToUpdate := ctx.dictLimit;   { match referencing will resume from there }
end;

function CompressHCContinueGeneric(stream: PLZ4_streamHC_t; src, dst: PByte;
  var srcSize: Integer; dstCapacity: Integer; limit: TLimit): Integer;
var
  sourceEnd, dictBegin, dictEnd: PByte;
  dictSize, delta: NativeUInt;
begin
  { auto-init if forgotten }
  if stream.prefixStart = nil then
    InitInternal(stream^, src);

  { check overflow }
  if NativeUInt(stream.EndPtr - stream.prefixStart) + stream.dictLimit > GB2 then
  begin
    dictSize := NativeUInt(stream.EndPtr - stream.prefixStart);
    if dictSize > KB64 then
      dictSize := KB64;
    LZ4_loadDictHC(stream, stream.EndPtr - dictSize, Integer(dictSize));
  end;

  { check if blocks follow each other }
  if src <> stream.EndPtr then
    SetExternalDict(stream^, src);

  { check overlapping input/dictionary space }
  sourceEnd := src + srcSize;
  dictBegin := stream.dictStart;
  dictEnd := stream.dictStart + Cardinal(stream.dictLimit - stream.lowLimit);
  if (sourceEnd > dictBegin) and (src < dictEnd) then
  begin
    if sourceEnd > dictEnd then
      sourceEnd := dictEnd;
    delta := NativeUInt(sourceEnd - stream.dictStart);
    stream.lowLimit := stream.lowLimit + Cardinal(delta);
    stream.dictStart := stream.dictStart + Cardinal(delta);
    { invalidate dictionary if it's too small }
    if Cardinal(stream.dictLimit - stream.lowLimit) < LZ4HC_HASHSIZE then
    begin
      stream.lowLimit := stream.dictLimit;
      stream.dictStart := stream.prefixStart;
    end;
  end;

  Result := CompressGenericInternal(stream^, src, dst, srcSize, dstCapacity,
    stream.compressionLevel, limit);
end;

function LZ4_compress_HC_continue(stream: PLZ4_streamHC_t; src, dst: Pointer;
  srcSize, dstCapacity: Integer): Integer;
var
  size: Integer;
begin
  size := srcSize;
  if dstCapacity < LZ4_compressBound(srcSize) then
    Result := CompressHCContinueGeneric(stream, src, dst, size, dstCapacity, limitedOutput)
  else
    Result := CompressHCContinueGeneric(stream, src, dst, size, dstCapacity, notLimited);
end;

function LZ4_saveDictHC(stream: PLZ4_streamHC_t; safeBuffer: Pointer; dictSize: Integer): Integer;
var
  prefixSize: Integer;
  endIndex: Cardinal;
begin
  prefixSize := Integer(stream.EndPtr - stream.prefixStart);
  if dictSize > KB64 then
    dictSize := KB64;
  if dictSize < 4 then
    dictSize := 0;
  if dictSize > prefixSize then
    dictSize := prefixSize;
  if dictSize > 0 then
    Move((stream.EndPtr - dictSize)^, safeBuffer^, dictSize);
  endIndex := Cardinal(NativeUInt(stream.EndPtr - stream.prefixStart)) + stream.dictLimit;
  if safeBuffer = nil then
    stream.EndPtr := nil
  else
    stream.EndPtr := PByte(safeBuffer) + dictSize;
  stream.prefixStart := safeBuffer;
  stream.dictLimit := endIndex - Cardinal(dictSize);
  stream.lowLimit := endIndex - Cardinal(dictSize);
  stream.dictStart := stream.prefixStart;
  if stream.nextToUpdate < stream.dictLimit then
    stream.nextToUpdate := stream.dictLimit;
  Result := dictSize;
end;

function LZ4_compress_HC_extStateHC(state: Pointer; src, dst: Pointer;
  srcSize, dstCapacity, compressionLevel: Integer): Integer;
var
  ctx: PLZ4_streamHC_t;
  size: Integer;
begin
  ctx := LZ4_initStreamHC(state, SizeOf(LZ4_streamHC_t));
  if ctx = nil then
    Exit(0);
  LZ4_resetStreamHC_fast(ctx, compressionLevel);
  InitInternal(ctx^, src);
  size := srcSize;
  if dstCapacity < LZ4_compressBound(srcSize) then
    Result := CompressGenericInternal(ctx^, src, dst, size, dstCapacity, compressionLevel, limitedOutput)
  else
    Result := CompressGenericInternal(ctx^, src, dst, size, dstCapacity, compressionLevel, notLimited);
end;

function LZ4_compress_HC(src, dst: Pointer; srcSize, dstCapacity, compressionLevel: Integer): Integer;
var
  state: PLZ4_streamHC_t;
begin
  state := AllocMem(SizeOf(LZ4_streamHC_t));
  try
    Result := LZ4_compress_HC_extStateHC(state, src, dst, srcSize, dstCapacity, compressionLevel);
  finally
    FreeMem(state);
  end;
end;

end.
