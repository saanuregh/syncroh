# The icon and the version that Windows shows for each program, as a `.res` file that the linker
# takes (`-C link-arg=<file>`).
{
  lib,
  runCommand,
  llvm,
  icons,
  version,
}:
let
  numbers = lib.replaceStrings [ "." ] [ "," ] "${lib.head (lib.splitString "-" version)}.0";
  script =
    name: description:
    builtins.toFile "${name}.rc" ''
      1 ICON "syncroh.ico"
      1 VERSIONINFO
      FILEVERSION ${numbers}
      PRODUCTVERSION ${numbers}
      FILEOS 0x40004
      FILETYPE 1
      BEGIN
        BLOCK "StringFileInfo"
        BEGIN
          BLOCK "040904b0"
          BEGIN
            VALUE "ProductName", "syncroh"
            VALUE "FileDescription", "${description}"
            VALUE "InternalName", "${name}"
            VALUE "OriginalFilename", "${name}.exe"
            VALUE "FileVersion", "${version}"
            VALUE "ProductVersion", "${version}"
            VALUE "LegalCopyright", "Licensed under MPL-2.0"
          END
        END
        BLOCK "VarFileInfo"
        BEGIN
          VALUE "Translation", 0x409, 1200
        END
      END
    '';
  # The Task Manager and the Settings call each program by its description.
  scripts = lib.mapAttrs script {
    syncroh = "syncroh";
    syncroh-background = "syncroh file sync";
    syncroh-tray = "syncroh tray icon";
  };
in
runCommand "syncroh-windows-resources" { nativeBuildInputs = [ llvm ]; } ''
  mkdir $out
  cp ${icons}/syncroh.ico .
  ${lib.concatStrings (
    lib.mapAttrsToList (name: file: ''
      cp ${file} ${name}.rc
      llvm-rc -no-preprocess -FO $out/${name}.res ${name}.rc
    '') scripts
  )}
''
