Attribute VB_Name = "LicenseSeat"
Option Explicit

' VB6 is a 32-bit process. Use the x86 DLL and printable ASCII arguments.
' Pass Len(value) for each byte count. Only LICENSESEAT_OK means success.
Public Const LICENSESEAT_OK As Long = 0
Public Const LICENSESEAT_DENIED As Long = 1
Public Const LICENSESEAT_INVALID_INPUT As Long = 2
Public Const LICENSESEAT_NETWORK_ERROR As Long = 3
Public Const LICENSESEAT_SERVER_ERROR As Long = 4
Public Const LICENSESEAT_AUTH_ERROR As Long = 5
Public Const LICENSESEAT_SEAT_LIMIT As Long = 6
Public Const LICENSESEAT_ALREADY_ACTIVATED As Long = 7
Public Const LICENSESEAT_INVALID_RESPONSE As Long = 8
Public Const LICENSESEAT_INTERNAL_ERROR As Long = 9

Public Declare Function LSInit Lib "licenseseat_c.dll" Alias "licenseseat_init" ( _
    ByRef Client As Long, ByVal ApiKey As String, ByVal ApiBytes As Long, _
    ByVal Product As String, ByVal ProductBytes As Long, _
    ByVal Fingerprint As String, ByVal FingerprintBytes As Long) As Long

Public Declare Function LSActivate Lib "licenseseat_c.dll" Alias "licenseseat_activate" ( _
    ByVal Client As Long, ByVal LicenseKey As String, ByVal KeyBytes As Long) As Long

Public Declare Function LSValidate Lib "licenseseat_c.dll" Alias "licenseseat_validate" ( _
    ByVal Client As Long, ByVal LicenseKey As String, ByVal KeyBytes As Long) As Long

Public Declare Function LSDeactivate Lib "licenseseat_c.dll" Alias "licenseseat_deactivate" ( _
    ByVal Client As Long, ByVal LicenseKey As String, ByVal KeyBytes As Long) As Long

Public Declare Function LSCheckEntitlement Lib "licenseseat_c.dll" Alias "licenseseat_check_entitlement" ( _
    ByVal Client As Long, ByVal Feature As String, ByVal FeatureBytes As Long) As Long

Public Declare Function LSVerifyMachineFile Lib "licenseseat_c.dll" Alias "licenseseat_verify_machine_file" ( _
    ByVal Certificate As String, ByVal CertificateBytes As Long, _
    ByVal Product As String, ByVal ProductBytes As Long, _
    ByVal Fingerprint As String, ByVal FingerprintBytes As Long, _
    ByVal LicenseKey As String, ByVal KeyBytes As Long, _
    ByVal PublicKey As String, ByVal PublicKeyBytes As Long, _
    ByVal MaxOfflineDays As Long) As Long

Public Declare Sub LSFree Lib "licenseseat_c.dll" Alias "licenseseat_free" (ByRef Client As Long)
