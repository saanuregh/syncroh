class Syncroh < Formula
  desc "Post-quantum peer-to-peer folder sync, without the menu bar app"
  homepage "https://github.com/saanuregh/syncroh"
  version "@VERSION@"
  license "MPL-2.0"

  depends_on :macos

  on_arm do
    url "https://github.com/saanuregh/syncroh/releases/download/v@VERSION@/syncroh-@VERSION@-aarch64-macos.tar.gz"
    sha256 "@SHA256:syncroh-@VERSION@-aarch64-macos.tar.gz@"
  end

  on_intel do
    url "https://github.com/saanuregh/syncroh/releases/download/v@VERSION@/syncroh-@VERSION@-x86_64-macos.tar.gz"
    sha256 "@SHA256:syncroh-@VERSION@-x86_64-macos.tar.gz@"
  end

  def install
    bin.install "syncroh"
  end

  def caveats
    <<~EOS
      Start syncroh at every login with
        #{HOMEBREW_PREFIX}/bin/syncroh service install
      and remove that with `syncroh service uninstall` before you uninstall this formula.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/syncroh --version")
  end
end
