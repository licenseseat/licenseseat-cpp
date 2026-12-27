unit LicenseSeat;

interface

const
  LICENSESEAT_OK = 0;
  LICENSESEAT_DENIED = 1;
  LICENSESEAT_INVALID_INPUT = 2;
  LICENSESEAT_NETWORK_ERROR = 3;
  LICENSESEAT_SERVER_ERROR = 4;
  LICENSESEAT_AUTH_ERROR = 5;
  LICENSESEAT_SEAT_LIMIT = 6;
  LICENSESEAT_ALREADY_ACTIVATED = 7;
  LICENSESEAT_INVALID_RESPONSE = 8;
  LICENSESEAT_INTERNAL_ERROR = 9;

{ Win32 and Win64. Pass PAnsiChar and the byte length of each AnsiString. }
function LSInit(var Client: Pointer; ApiKey: PAnsiChar; ApiBytes: LongInt;
  Product: PAnsiChar; ProductBytes: LongInt; Fingerprint: PAnsiChar;
  FingerprintBytes: LongInt): LongInt; stdcall;
  external 'licenseseat_c.dll' name 'licenseseat_init';

function LSActivate(Client: Pointer; LicenseKey: PAnsiChar; KeyBytes: LongInt): LongInt;
  stdcall; external 'licenseseat_c.dll' name 'licenseseat_activate';

function LSValidate(Client: Pointer; LicenseKey: PAnsiChar; KeyBytes: LongInt): LongInt;
  stdcall; external 'licenseseat_c.dll' name 'licenseseat_validate';

function LSDeactivate(Client: Pointer; LicenseKey: PAnsiChar; KeyBytes: LongInt): LongInt;
  stdcall; external 'licenseseat_c.dll' name 'licenseseat_deactivate';

function LSCheckEntitlement(Client: Pointer; Feature: PAnsiChar; FeatureBytes: LongInt): LongInt;
  stdcall; external 'licenseseat_c.dll' name 'licenseseat_check_entitlement';

function LSVerifyMachineFile(Certificate: PAnsiChar; CertificateBytes: LongInt;
  Product: PAnsiChar; ProductBytes: LongInt; Fingerprint: PAnsiChar;
  FingerprintBytes: LongInt; LicenseKey: PAnsiChar; KeyBytes: LongInt;
  PublicKey: PAnsiChar; PublicKeyBytes: LongInt; MaxOfflineDays: LongInt): LongInt;
  stdcall; external 'licenseseat_c.dll' name 'licenseseat_verify_machine_file';

procedure LSFree(var Client: Pointer);
  stdcall; external 'licenseseat_c.dll' name 'licenseseat_free';

implementation

end.
