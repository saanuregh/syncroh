cask "syncroh-app" do
  arch arm: "aarch64", intel: "x86_64"

  version "@VERSION@"
  sha256 arm:   "@SHA256:syncroh-app-@VERSION@-aarch64-macos.zip@",
         intel: "@SHA256:syncroh-app-@VERSION@-x86_64-macos.zip@"

  url "https://github.com/saanuregh/syncroh/releases/download/v#{version}/syncroh-app-#{version}-#{arch}-macos.zip"
  name "Syncroh"
  desc "Peer-to-peer folder sync with a menu bar icon"
  homepage "https://github.com/saanuregh/syncroh"

  depends_on macos: ">= :big_sur"

  app "Syncroh.app"
  binary "#{appdir}/Syncroh.app/Contents/MacOS/syncroh"

  # Homebrew does this before an upgrade too, so the agents that start syncroh at login must not
  # be in it: nothing would put them back.
  uninstall quit: "io.github.saanuregh.syncroh"

  # Also the config, the index and a key kept in a file; a key in the Keychain stays.
  zap launchctl: [
        "io.github.saanuregh.syncroh.daemon",
        "io.github.saanuregh.syncroh.tray",
      ],
      delete:    [
        "~/Library/LaunchAgents/io.github.saanuregh.syncroh.daemon.plist",
        "~/Library/LaunchAgents/io.github.saanuregh.syncroh.tray.plist",
      ],
      trash:     "~/Library/Application Support/syncroh"

  caveats <<~EOS
    Syncroh.app is not signed by Apple yet, so macOS blocks it the first time. Open it once,
    then allow it in System Settings > Privacy & Security.

    Before you uninstall it, run `syncroh service uninstall` and untick "Start at login" in the
    icon's menu.
  EOS
end
