program checksums_minimal;

{$APPTYPE CONSOLE}

// Minimal version without external dependencies
// Uses only basic Delphi capabilities and WinAPI

// WinAPI function declarations (Unicode version)
function CreateFileW(lpFileName: PWideChar; dwDesiredAccess, dwShareMode: LongWord;
  lpSecurityAttributes: Pointer; dwCreationDisposition, dwFlagsAndAttributes: LongWord;
  hTemplateFile: LongWord): LongWord; stdcall; external 'kernel32.dll';
function ReadFile(hFile: LongWord; var Buffer; nNumberOfBytesToRead: LongWord;
  var lpNumberOfBytesRead: LongWord; lpOverlapped: Pointer): LongBool; stdcall; external 'kernel32.dll';
function CloseHandle(hObject: LongWord): LongBool; stdcall; external 'kernel32.dll';

const
  GENERIC_READ = $80000000;
  FILE_SHARE_READ = $00000001;
  OPEN_EXISTING = 3;
  FILE_ATTRIBUTE_NORMAL = $00000080;
  INVALID_HANDLE_VALUE = LongWord(-1);

type
  TChecksumAlgorithm = (caCRC32, caAdler32);

// String manipulation functions
function IntToHex(Value: LongWord; Digits: Integer): string;
const
  HexChars: array[0..15] of Char = '0123456789ABCDEF';
var
  i: Integer;
begin
  SetLength(Result, Digits);
  for i := Digits downto 1 do
  begin
    Result[i] := HexChars[Value and $F];
    Value := Value shr 4;
  end;
end;

function UpCase(Ch: Char): Char;
begin
  if (Ch >= 'a') and (Ch <= 'z') then
    Result := Chr(Ord(Ch) - 32)
  else
    Result := Ch;
end;

// CRC32 implementation
function CalculateCRC32(const FileName: string): string;
var
  hFile: LongWord;
  Buffer: array[0..8191] of Byte;
  BytesRead: LongWord;
  CRC: Cardinal;
  i, j: Integer;
  Table: array[0..255] of Cardinal;
  Polynomial: Cardinal;
begin
  // Initialize CRC32 table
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

  // Compute CRC32
  hFile := CreateFileW(PWideChar(FileName), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if hFile = INVALID_HANDLE_VALUE then
  begin
    Result := 'ERROR';
    Exit;
  end;
  try
    CRC := $FFFFFFFF;
    repeat
      if not ReadFile(hFile, Buffer, SizeOf(Buffer), BytesRead, nil) then
        BytesRead := 0;
      for i := 0 to Integer(BytesRead) - 1 do
        CRC := (CRC shr 8) xor Table[Byte(CRC xor Buffer[i])];
    until BytesRead = 0;
    CRC := not CRC;
    Result := IntToHex(CRC, 8);
  finally
    CloseHandle(hFile);
  end;
end;

// Adler-32 implementation
function CalculateAdler32(const FileName: string): string;
var
  hFile: LongWord;
  Buffer: array[0..8191] of Byte;
  BytesRead: LongWord;
  A, B: LongWord;
  i: Integer;
const
  ModAdler = 65521;
begin
  hFile := CreateFileW(PWideChar(FileName), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if hFile = INVALID_HANDLE_VALUE then
  begin
    Result := 'ERROR';
    Exit;
  end;
  try
    A := 1;
    B := 0;
    repeat
      if not ReadFile(hFile, Buffer, SizeOf(Buffer), BytesRead, nil) then
        BytesRead := 0;
      for i := 0 to Integer(BytesRead) - 1 do
      begin
        A := (A + Buffer[i]) mod ModAdler;
        B := (B + A) mod ModAdler;
      end;
    until BytesRead = 0;
    Result := IntToHex((B shl 16) or A, 8);
  finally
    CloseHandle(hFile);
  end;
end;

function FileExists(const FileName: string): Boolean;
var
  hFile: LongWord;
begin
  hFile := CreateFileW(PWideChar(FileName), GENERIC_READ, FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  Result := hFile <> INVALID_HANDLE_VALUE;
  if Result then
    CloseHandle(hFile);
end;

function ParseAlgorithm(const AlgStr: string): TChecksumAlgorithm;
var
  UpperStr: string;
  i: Integer;
begin
  UpperStr := '';
  for i := 1 to Length(AlgStr) do
    UpperStr := UpperStr + UpCase(AlgStr[i]);
  if UpperStr = 'ADLER' then
    Result := caAdler32
  else
    Result := caCRC32;
end;

procedure PrintUsage;
begin
  WriteLn('Checksums Minimal v1.0 - Console utility for computing checksums');
  WriteLn('');
  WriteLn('Usage:');
  WriteLn('  checksums_minimal.exe <file> [algorithm]');
  WriteLn('');
  WriteLn('Algorithms:');
  WriteLn('  crc32  - CRC32 (default)');
  WriteLn('  adler  - Adler-32');
end;

var
  FileName: string;
  Algorithm: TChecksumAlgorithm;
  Checksum: string;
begin
  if ParamCount < 1 then
  begin
    PrintUsage;
    Exit;
  end;

  FileName := ParamStr(1);

  if not FileExists(FileName) then
  begin
    WriteLn('Error: file not found');
    Exit;
  end;

  if ParamCount >= 2 then
    Algorithm := ParseAlgorithm(ParamStr(2))
  else
    Algorithm := caCRC32;

  Write('Computing checksum... ');
  case Algorithm of
    caCRC32:
      begin
        Checksum := CalculateCRC32(FileName);
        WriteLn('CRC32: ' + Checksum);
      end;
    caAdler32:
      begin
        Checksum := CalculateAdler32(FileName);
        WriteLn('Adler-32: ' + Checksum);
      end;
  end;
end.
