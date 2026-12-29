# The app's icon for macOS and Windows, drawn from the one SVG file.
{
  runCommand,
  resvg,
  icoutils,
  libicns,
}:
runCommand "syncroh-icons"
  {
    nativeBuildInputs = [
      resvg
      icoutils
      libicns
    ];
  }
  ''
    for size in 16 24 32 48 64 128 256 512 1024; do
      resvg -w $size -h $size ${../packaging/linux/io.github.saanuregh.syncroh.svg} $size.png
    done
    mkdir $out
    icotool -c -o $out/syncroh.ico 16.png 24.png 32.png 48.png 64.png --raw=256.png
    png2icns $out/syncroh.icns 16.png 32.png 128.png 256.png 512.png 1024.png
  ''
