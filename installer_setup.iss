; =============================================================================
; CipherSphere — Inno Setup Script (حزمة تثبيت ويندوز المتكاملة)
; =============================================================================
; إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
; تحت إشراف الأستاذة: سبأ زمام
; =============================================================================

[Setup]
AppId={{D8192842-0F9E-4C21-817E-123456789ABC}
AppName=CipherSphere
AppVersion=1.0.0
AppPublisher=CipherSphere Academy
AppPublisherURL=https://github.com/CipherSphere
AppSupportURL=https://github.com/CipherSphere
AppUpdatesURL=https://github.com/CipherSphere
DefaultDirName={autopf}\CipherSphere
DefaultGroupName=CipherSphere
DisableProgramGroupPage=yes
OutputDir=output_setup
OutputBaseFilename=CipherSphere_Setup_v1.0
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "dist\CipherSphere.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\CipherSphere"; Filename: "{app}\CipherSphere.exe"
Name: "{group}\{cm:UninstallProgram,CipherSphere}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\CipherSphere"; Filename: "{app}\CipherSphere.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\CipherSphere.exe"; Description: "{cm:LaunchProgram,CipherSphere}"; Flags: nowait postinstall skipifsilent
