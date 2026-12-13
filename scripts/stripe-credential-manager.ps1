$credentialManagerSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class BesaStripeCredentialManager {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  private struct CREDENTIAL {
    public int Flags; public int Type; public string TargetName; public string Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public int CredentialBlobSize;
    public IntPtr CredentialBlob; public int Persist; public int AttributeCount; public IntPtr Attributes;
    public string TargetAlias; public string UserName;
  }
  [DllImport("Advapi32.dll", EntryPoint="CredReadW", CharSet=CharSet.Unicode, SetLastError=true)]
  private static extern bool CredRead(string target, int type, int flags, out IntPtr credential);
  [DllImport("Advapi32.dll", EntryPoint="CredWriteW", CharSet=CharSet.Unicode, SetLastError=true)]
  private static extern bool CredWrite(ref CREDENTIAL credential, int flags);
  [DllImport("Advapi32.dll", EntryPoint="CredDeleteW", CharSet=CharSet.Unicode, SetLastError=true)]
  private static extern bool CredDelete(string target, int type, int flags);
  [DllImport("Advapi32.dll")] private static extern void CredFree(IntPtr buffer);
  private static void SecureZero(IntPtr buffer, int length) {
    if (buffer == IntPtr.Zero || length <= 0) return;
    for (int i=0; i<length; i++) Marshal.WriteByte(buffer, i, 0);
  }
  public static string Read(string target) {
    IntPtr p;
    if (!CredRead(target, 1, 0, out p)) {
      int e = Marshal.GetLastWin32Error(); if (e == 1168) return null; throw new Win32Exception(e);
    }
    try { var c=(CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
      if (c.CredentialBlob == IntPtr.Zero || c.CredentialBlobSize < 2 || (c.CredentialBlobSize % 2) != 0) return null;
      return Marshal.PtrToStringUni(c.CredentialBlob, c.CredentialBlobSize / 2);
    } finally { CredFree(p); }
  }
  public static void Write(string target, string value) {
    IntPtr blob=Marshal.StringToCoTaskMemUni(value); int size=checked(value.Length * 2); int allocated=checked((value.Length + 1) * 2);
    try { var c=new CREDENTIAL { Type=1, TargetName=target, CredentialBlob=blob, CredentialBlobSize=size,
        Persist=2, UserName=Environment.UserName };
      if (!CredWrite(ref c, 0)) throw new Win32Exception(Marshal.GetLastWin32Error());
    } finally { try { SecureZero(blob, allocated); } finally { Marshal.FreeCoTaskMem(blob); } }
  }
  public static void Delete(string target) { if (!CredDelete(target, 1, 0)) { int e=Marshal.GetLastWin32Error(); if(e!=1168) throw new Win32Exception(e); } }
}
'@
if (-not ('BesaStripeCredentialManager' -as [type])) { Add-Type -TypeDefinition $credentialManagerSource -ErrorAction Stop }
$script:StripeQualificationCredentialTarget = 'BESA/StripeSandboxQualification'
