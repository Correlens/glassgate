# Formula for Correlens/homebrew-tap (Formula/glasstap.rb).
# Refresh SHA-256 values from the GitHub Release `SHA256SUMS` asset on each release.
class Glasstap < Formula
  desc "Per-process L7 egress inspector, secret-redacting proxy, AI/MCP decoder, and File Vault"
  homepage "https://correlens.github.io/glasstap/"
  version "0.6.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-arm64.tar.gz"
      sha256 "44b43b3059030b785d3b1c2f5625cd5d47fdf1891d03fa3f86834d4a0a169a77"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-x86_64.tar.gz"
      sha256 "349a0a99a126103b76cb66451ce911286bc66ee26ba90d2b2eef3184f1439fcb"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-arm64.tar.gz"
      sha256 "a77bc49c2e0a5a1c4013c84f1754aec5af5d986aac737f61d92055fbf992aeba"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-x86_64.tar.gz"
      sha256 "a956fe0aafe03f49a92698eff8f344846723718683a92f81f5a2011f9ef9ee76"
    end
  end

  def install
    bin.install "glasstap"
    bin.install_symlink "glasstap" => "gtap"
    pkgshare.install "NOTICE" if File.exist?("NOTICE")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/glasstap --no-banner --version")
  end
end
