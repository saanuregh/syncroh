# The build tool of the UI framework NSH, which `apps/phone` is written with. Its published programs,
# since it is not in nixpkgs. The version is that of the `nsh-*` crates in `Cargo.toml`.
{
  lib,
  stdenvNoCC,
  stdenv,
  fetchurl,
  autoPatchelfHook,
}:
let
  version = "0.11.1";
  release =
    name: hash:
    fetchurl {
      url = "https://github.com/longbridge/nsh/releases/download/v${version}/${name}.tar.gz";
      inherit hash;
    };
in
stdenvNoCC.mkDerivation {
  pname = "nsh";
  inherit version;
  srcs = [
    (release "nsh-linux-x86_64" "sha256-JFhRGxmOMeLFYaXKSsNLyE0PS88zWe/2mA08IzhQh7U=")
    # What Android packages are made of besides the app.
    (release "nsh-android" "sha256-VRdJ15tlao54bm4w1HWgVbbAF5hnZYmxff1OCElPj4k=")
  ];
  sourceRoot = "nsh";
  nativeBuildInputs = [ autoPatchelfHook ];
  buildInputs = [ (lib.getLib stdenv.cc.cc) ];
  installPhase = ''
    runHook preInstall
    # Its runner for Linux windows needs GTK, and no app here opens one.
    rm -r runtime/linux
    mkdir $out
    cp -r . $out
    runHook postInstall
  '';
  # Android's libraries stay as they are.
  dontStrip = true;
  dontAutoPatchelf = true;
  postFixup = "autoPatchelf $out/bin";
  meta = {
    description = "Build tool of the Native Shell UI framework";
    homepage = "https://nsh.dev";
    license = lib.licenses.asl20;
    platforms = [ "x86_64-linux" ];
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
    mainProgram = "nsh";
  };
}
