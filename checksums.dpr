program checksums;

{$APPTYPE CONSOLE}

uses
  SysUtils,
  Classes;

type
  TChecksumAlgorithm = (caCRC32, caAdler32, caMD5, caSHA1);

// Реализация CRC32
function CalculateCRC32(const FileName: string): string;
var
  Stream: TFileStream;
  Buffer: array[0..8191] of Byte;
  BytesRead: Integer;
  CRC: Cardinal;
  i, j: Integer;
  Table: array[0..255] of Cardinal;
  Polynomial: Cardinal;
begin
  // Инициализация таблицы CRC32
  Polynomial := $EDB88320;
  for i := 0 to 255 do
  begin
    CRC := i;
    for j := 0 to 7 do
    begin
      if (CRC and 1) <> 0 then
        CRC := (CRC shr 1) xor Polynomial
      else
        CRC := CRC shr 1;
    end;
    Table[i] := CRC;
  end;

  // Вычисление CRC32
  Stream := TFileStream.Create(FileName, fmOpenRead or fmShareDenyWrite);
  try
    CRC := $FFFFFFFF;
    BytesRead := Stream.Read(Buffer, SizeOf(Buffer));
    while BytesRead > 0 do
    begin
      for i := 0 to BytesRead - 1 do
        CRC := (CRC shr 8) xor Table[Byte(CRC xor Buffer[i])];
      BytesRead := Stream.Read(Buffer, SizeOf(Buffer));
    end;
    CRC := not CRC;
    Result := IntToHex(CRC, 8);
  finally
    Stream.Free;
  end;
end;

// Реализация Adler-32
function CalculateAdler32(const FileName: string): string;
var
  Stream: TFileStream;
  Buffer: array[0..8191] of Byte;
  BytesRead: Integer;
  A, B: LongWord;
  i: Integer;
const
  ModAdler = 65521;
begin
  Stream := TFileStream.Create(FileName, fmOpenRead or fmShareDenyWrite);
  try
    A := 1;
    B := 0;
    BytesRead := Stream.Read(Buffer, SizeOf(Buffer));
    while BytesRead > 0 do
    begin
      for i := 0 to BytesRead - 1 do
      begin
        A := (A + Buffer[i]) mod ModAdler;
        B := (B + A) mod ModAdler;
      end;
      BytesRead := Stream.Read(Buffer, SizeOf(Buffer));
    end;
    Result := IntToHex((B shl 16) or A, 8);
  finally
    Stream.Free;
  end;
end;

// Простая реализация MD5
type
  TMD5Context = record
    State: array[0..3] of LongWord;
    Count: array[0..1] of LongWord;
    Buffer: array[0..63] of Byte;
  end;

const
  MD5_PADDING: array[0..63] of Byte = (
    $80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
  );

function F(x, y, z: LongWord): LongWord;
begin
  Result := (x and y) or ((not x) and z);
end;

function G(x, y, z: LongWord): LongWord;
begin
  Result := (x and z) or (y and (not z));
end;

function H(x, y, z: LongWord): LongWord;
begin
  Result := x xor y xor z;
end;

function I(x, y, z: LongWord): LongWord;
begin
  Result := y xor (x or (not z));
end;

function RotateLeft(Value: LongWord; Amount: Byte): LongWord;
begin
  Result := (Value shl Amount) or (Value shr (32 - Amount));
end;

procedure FF(var a: LongWord; b, c, d, x: LongWord; s: Byte; ac: LongWord);
begin
  a := a + F(b, c, d) + x + ac;
  a := RotateLeft(a, s);
  a := a + b;
end;

procedure GG(var a: LongWord; b, c, d, x: LongWord; s: Byte; ac: LongWord);
begin
  a := a + G(b, c, d) + x + ac;
  a := RotateLeft(a, s);
  a := a + b;
end;

procedure HH(var a: LongWord; b, c, d, x: LongWord; s: Byte; ac: LongWord);
begin
  a := a + H(b, c, d) + x + ac;
  a := RotateLeft(a, s);
  a := a + b;
end;

procedure II(var a: LongWord; b, c, d, x: LongWord; s: Byte; ac: LongWord);
begin
  a := a + I(b, c, d) + x + ac;
  a := RotateLeft(a, s);
  a := a + b;
end;

procedure MD5Init(var Context: TMD5Context);
begin
  FillChar(Context, SizeOf(Context), 0);
  Context.State[0] := $67452301;
  Context.State[1] := $EFCDAB89;
  Context.State[2] := $98BADCFE;
  Context.State[3] := $10325476;
end;

procedure MD5Transform(var State: array of LongWord; const Block: array of Byte);
var
  a, b, c, d: LongWord;
  x: array[0..15] of LongWord;
  i: Integer;
begin
  a := State[0];
  b := State[1];
  c := State[2];
  d := State[3];

  for i := 0 to 15 do
    x[i] := Block[i * 4] or (Block[i * 4 + 1] shl 8) or
            (Block[i * 4 + 2] shl 16) or (Block[i * 4 + 3] shl 24);

  FF(a, b, c, d, x[0], 7, $D76AA478);
  FF(d, a, b, c, x[1], 12, $E8C7B756);
  FF(c, d, a, b, x[2], 17, $242070DB);
  FF(b, c, d, a, x[3], 22, $C1BDCEEE);
  FF(a, b, c, d, x[4], 7, $F57C0FAF);
  FF(d, a, b, c, x[5], 12, $4787C62A);
  FF(c, d, a, b, x[6], 17, $A8304613);
  FF(b, c, d, a, x[7], 22, $FD469501);
  FF(a, b, c, d, x[8], 7, $698098D8);
  FF(d, a, b, c, x[9], 12, $8B44F7AF);
  FF(c, d, a, b, x[10], 17, $FFFF5BB1);
  FF(b, c, d, a, x[11], 22, $895CD7BE);
  FF(a, b, c, d, x[12], 7, $6B901122);
  FF(d, a, b, c, x[13], 12, $FD987193);
  FF(c, d, a, b, x[14], 17, $A679438E);
  FF(b, c, d, a, x[15], 22, $49B40821);

  GG(a, b, c, d, x[1], 5, $F61E2562);
  GG(d, a, b, c, x[6], 9, $C040B340);
  GG(c, d, a, b, x[11], 14, $265E5A51);
  GG(b, c, d, a, x[0], 20, $E9B6C7AA);
  GG(a, b, c, d, x[5], 5, $D62F105D);
  GG(d, a, b, c, x[10], 9, $2441453);
  GG(c, d, a, b, x[15], 14, $D8A1E681);
  GG(b, c, d, a, x[4], 20, $E7D3FBC8);
  GG(a, b, c, d, x[9], 5, $21E1CDE6);
  GG(d, a, b, c, x[14], 9, $C33707D6);
  GG(c, d, a, b, x[3], 14, $F4D50D87);
  GG(b, c, d, a, x[8], 20, $455A14ED);
  GG(a, b, c, d, x[13], 5, $A9E3E905);
  GG(d, a, b, c, x[2], 9, $FCEFA3F8);
  GG(c, d, a, b, x[7], 14, $676F02D9);
  GG(b, c, d, a, x[12], 20, $8D2A4C8A);

  HH(a, b, c, d, x[5], 4, $FFFA3942);
  HH(d, a, b, c, x[8], 11, $8771F681);
  HH(c, d, a, b, x[11], 16, $6D9D6122);
  HH(b, c, d, a, x[14], 23, $FDE5380C);
  HH(a, b, c, d, x[1], 4, $A4BEEA44);
  HH(d, a, b, c, x[4], 11, $4BDECFA9);
  HH(c, d, a, b, x[7], 16, $F6BB4B60);
  HH(b, c, d, a, x[10], 23, $BEBFBC70);
  HH(a, b, c, d, x[13], 4, $289B7EC6);
  HH(d, a, b, c, x[0], 11, $EAA127FA);
  HH(c, d, a, b, x[3], 16, $D4EF3085);
  HH(b, c, d, a, x[6], 23, $4881D05);
  HH(a, b, c, d, x[9], 4, $D9D4D039);
  HH(d, a, b, c, x[12], 11, $E6DB99E5);
  HH(c, d, a, b, x[15], 16, $1FA27CF8);
  HH(b, c, d, a, x[2], 23, $C4AC5665);

  II(a, b, c, d, x[0], 6, $F4292244);
  II(d, a, b, c, x[7], 10, $432AFF97);
  II(c, d, a, b, x[14], 15, $AB9423A7);
  II(b, c, d, a, x[5], 21, $FC93A039);
  II(a, b, c, d, x[12], 6, $655B59C3);
  II(d, a, b, c, x[3], 10, $8F0CCC92);
  II(c, d, a, b, x[10], 15, $FFEFF47D);
  II(b, c, d, a, x[1], 21, $85845DD1);
  II(a, b, c, d, x[8], 6, $6FA87E4F);
  II(d, a, b, c, x[15], 10, $FE2CE6E0);
  II(c, d, a, b, x[6], 15, $A3014314);
  II(b, c, d, a, x[13], 21, $4E0811A1);
  II(a, b, c, d, x[4], 6, $F7537E82);
  II(d, a, b, c, x[11], 10, $BD3AF235);
  II(c, d, a, b, x[2], 15, $2AD7D2BB);
  II(b, c, d, a, x[9], 21, $EB86D391);

  State[0] := State[0] + a;
  State[1] := State[1] + b;
  State[2] := State[2] + c;
  State[3] := State[3] + d;
end;

procedure MD5Update(var Context: TMD5Context; const Input: array of Byte; Length: Integer);
var
  i, index, partLen: Integer;
  TempBlock: array[0..63] of Byte;
begin
  index := (Context.Count[0] shr 3) and $3F;
  Inc(Context.Count[0], Length shl 3);
  if Context.Count[0] < (Length shl 3) then
    Inc(Context.Count[1]);
  Inc(Context.Count[1], Length shr 29);
  partLen := 64 - index;
  if Length >= partLen then
  begin
    Move(Input[0], Context.Buffer[index], partLen);
    MD5Transform(Context.State, Context.Buffer);
    i := partLen;
    while (i + 63) < Length do
    begin
      Move(Input[i], TempBlock, 64);
      MD5Transform(Context.State, TempBlock);
      Inc(i, 64);
    end;
    index := 0;
  end
  else
    i := 0;
  if i < Length then
    Move(Input[i], Context.Buffer[index], Length - i);
end;

procedure MD5Final(var Context: TMD5Context; var Digest: array of Byte);
var
  bits: array[0..7] of Byte;
  index, padLen: Integer;
  i: Integer;
begin
  for i := 0 to 7 do
    bits[i] := Byte(Context.Count[i div 4] shr ((i mod 4) * 8));
  index := (Context.Count[0] shr 3) and $3F;
  if index < 56 then
    padLen := 56 - index
  else
    padLen := 120 - index;
  MD5Update(Context, MD5_PADDING, padLen);
  MD5Update(Context, bits, 8);
  for i := 0 to 15 do
    Digest[i] := Byte(Context.State[i div 4] shr ((i mod 4) * 8));
end;

function CalculateMD5(const FileName: string): string;
var
  Stream: TFileStream;
  Context: TMD5Context;
  Buffer: array[0..8191] of Byte;
  Digest: array[0..15] of Byte;
  BytesRead: Integer;
  i: Integer;
begin
  MD5Init(Context);
  Stream := TFileStream.Create(FileName, fmOpenRead or fmShareDenyWrite);
  try
    BytesRead := Stream.Read(Buffer, SizeOf(Buffer));
    while BytesRead > 0 do
    begin
      MD5Update(Context, Buffer, BytesRead);
      BytesRead := Stream.Read(Buffer, SizeOf(Buffer));
    end;
  finally
    Stream.Free;
  end;
  MD5Final(Context, Digest);
  Result := '';
  for i := 0 to 15 do
    Result := Result + IntToHex(Digest[i], 2);
end;

// Простая реализация SHA-1
type
  TSHA1Context = record
    H: array[0..4] of LongWord;
    Length: Int64;
    Buffer: array[0..63] of Byte;
    BufferIndex: Integer;
  end;

function SHA1F(t: Integer; b, c, d: LongWord): LongWord;
begin
  if t < 20 then
    Result := (b and c) or ((not b) and d)
  else if t < 40 then
    Result := b xor c xor d
  else if t < 60 then
    Result := (b and c) or (b and d) or (c and d)
  else
    Result := b xor c xor d;
end;

function SHA1K(t: Integer): LongWord;
begin
  if t < 20 then
    Result := $5A827999
  else if t < 40 then
    Result := $6ED9EBA1
  else if t < 60 then
    Result := $8F1BBCDC
  else
    Result := $CA62C1D6;
end;

function SHA1RotateLeft(value: LongWord; bits: Integer): LongWord;
begin
  Result := (value shl bits) or (value shr (32 - bits));
end;

procedure SHA1Transform(var Context: TSHA1Context);
var
  W: array[0..79] of LongWord;
  a, b, c, d, e: LongWord;
  t: Integer;
  temp: LongWord;
begin
  for t := 0 to 15 do
    W[t] := (Context.Buffer[t * 4] shl 24) or
            (Context.Buffer[t * 4 + 1] shl 16) or
            (Context.Buffer[t * 4 + 2] shl 8) or
            Context.Buffer[t * 4 + 3];

  for t := 16 to 79 do
    W[t] := SHA1RotateLeft(W[t - 3] xor W[t - 8] xor W[t - 14] xor W[t - 16], 1);

  a := Context.H[0];
  b := Context.H[1];
  c := Context.H[2];
  d := Context.H[3];
  e := Context.H[4];

  for t := 0 to 79 do
  begin
    temp := SHA1RotateLeft(a, 5) + SHA1F(t, b, c, d) + e + W[t] + SHA1K(t);
    e := d;
    d := c;
    c := SHA1RotateLeft(b, 30);
    b := a;
    a := temp;
  end;

  Inc(Context.H[0], a);
  Inc(Context.H[1], b);
  Inc(Context.H[2], c);
  Inc(Context.H[3], d);
  Inc(Context.H[4], e);
end;

procedure SHA1Init(var Context: TSHA1Context);
begin
  Context.H[0] := $67452301;
  Context.H[1] := $EFCDAB89;
  Context.H[2] := $98BADCFE;
  Context.H[3] := $10325476;
  Context.H[4] := $C3D2E1F0;
  Context.Length := 0;
  Context.BufferIndex := 0;
end;

procedure SHA1Update(var Context: TSHA1Context; const Data: array of Byte; Length: Integer);
var
  i: Integer;
begin
  for i := 0 to Length - 1 do
  begin
    Context.Buffer[Context.BufferIndex] := Data[i];
    Inc(Context.BufferIndex);
    Inc(Context.Length, 8);
    if Context.BufferIndex = 64 then
    begin
      SHA1Transform(Context);
      Context.BufferIndex := 0;
    end;
  end;
end;

procedure SHA1Final(var Context: TSHA1Context; var Digest: array of Byte);
var
  i: Integer;
  bitLength: Int64;
begin
  Context.Buffer[Context.BufferIndex] := $80;
  Inc(Context.BufferIndex);
  if Context.BufferIndex > 56 then
  begin
    FillChar(Context.Buffer[Context.BufferIndex], 64 - Context.BufferIndex, 0);
    SHA1Transform(Context);
    Context.BufferIndex := 0;
  end;
  FillChar(Context.Buffer[Context.BufferIndex], 56 - Context.BufferIndex, 0);
  // Записываем длину в битах в big-endian формате (последние 8 байт)
  bitLength := Context.Length;
  for i := 63 downto 56 do
  begin
    Context.Buffer[i] := Byte(bitLength and $FF);
    bitLength := bitLength shr 8;
  end;
  SHA1Transform(Context);
  // Копируем хеш в digest в big-endian формате
  for i := 0 to 19 do
    Digest[i] := Byte(Context.H[i div 4] shr ((3 - (i mod 4)) * 8));
end;

function CalculateSHA1(const FileName: string): string;
var
  Stream: TFileStream;
  Context: TSHA1Context;
  Buffer: array[0..8191] of Byte;
  Digest: array[0..19] of Byte;
  BytesRead: Integer;
  i: Integer;
begin
  SHA1Init(Context);
  Stream := TFileStream.Create(FileName, fmOpenRead or fmShareDenyWrite);
  try
    BytesRead := Stream.Read(Buffer, SizeOf(Buffer));
    while BytesRead > 0 do
    begin
      SHA1Update(Context, Buffer, BytesRead);
      BytesRead := Stream.Read(Buffer, SizeOf(Buffer));
    end;
  finally
    Stream.Free;
  end;
  SHA1Final(Context, Digest);
  Result := '';
  for i := 0 to 19 do
    Result := Result + IntToHex(Digest[i], 2);
end;

procedure PrintUsage;
begin
  WriteLn('Checksums v1.0 - Консольная утилита для вычисления контрольных сумм');
  WriteLn('');
  WriteLn('Использование:');
  WriteLn('  checksums.exe <файл> [алгоритм]');
  WriteLn('');
  WriteLn('Алгоритмы:');
  WriteLn('  crc32  - CRC32 (по умолчанию)');
  WriteLn('  adler  - Adler-32');
  WriteLn('  md5    - MD5');
  WriteLn('  sha1   - SHA-1');
  WriteLn('');
  WriteLn('Примеры:');
  WriteLn('  checksums.exe file.txt');
  WriteLn('  checksums.exe file.txt crc32');
  WriteLn('  checksums.exe file.txt md5');
end;

function ParseAlgorithm(const AlgStr: string): TChecksumAlgorithm;
var
  UpperStr: string;
begin
  UpperStr := UpperCase(AlgStr);
  if UpperStr = 'ADLER' then
    Result := caAdler32
  else if UpperStr = 'MD5' then
    Result := caMD5
  else if UpperStr = 'SHA1' then
    Result := caSHA1
  else
    Result := caCRC32;
end;

var
  FileName: string;
  Algorithm: TChecksumAlgorithm;
  Checksum: string;
begin
  try
    if ParamCount < 1 then
    begin
      PrintUsage;
      ExitCode := 1;
      Exit;
    end;

    FileName := ParamStr(1);
    if not FileExists(FileName) then
    begin
      WriteLn(Format('Ошибка: файл "%s" не найден', [FileName]));
      ExitCode := 1;
      Exit;
    end;

    if ParamCount >= 2 then
      Algorithm := ParseAlgorithm(ParamStr(2))
    else
      Algorithm := caCRC32;

    Write('Вычисление контрольной суммы... ');
    case Algorithm of
      caCRC32:
        begin
          Checksum := CalculateCRC32(FileName);
          WriteLn(Format('CRC32: %s', [Checksum]));
        end;
      caAdler32:
        begin
          Checksum := CalculateAdler32(FileName);
          WriteLn(Format('Adler-32: %s', [Checksum]));
        end;
      caMD5:
        begin
          Checksum := CalculateMD5(FileName);
          WriteLn(Format('MD5: %s', [Checksum]));
        end;
      caSHA1:
        begin
          Checksum := CalculateSHA1(FileName);
          WriteLn(Format('SHA-1: %s', [Checksum]));
        end;
    end;
  except
    on E: Exception do
    begin
      WriteLn(Format('Ошибка: %s', [E.Message]));
      ExitCode := 1;
    end;
  end;
end.
