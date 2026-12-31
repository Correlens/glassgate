# Formula for Correlens/homebrew-tap (Formula/glasstap.rb).
# Refresh SHA-256 values from the GitHub Release `SHA256SUMS` asset on each release.
class Glasstap < Formula
  desc "Per-process L7 egress inspector, secret-redacting proxy, AI/MCP decoder, and File Vault"
  homepage "https://correlens.github.io/glasstap/"
  version "0.6.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-arm64.tar.gz"
      sha256 "ac7bcbd773bc0cb3b43f22be471a54c950e97f29364e62fc11dc3f486f95fcd2"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-x86_64.tar.gz"
      sha256 "b1ad1f0186b619bdc18d0cdc0f15c269493d373770158a3597e1650d2890cee9"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-arm64.tar.gz"
      sha256 "480ef85ef4bebf68bff4c5e915824f7f4ffce96ec69a63b092331deefa0e7a99"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-x86_64.tar.gz"
      sha256 "57340840c9c47c20c0aa1b9ff2c1f963fc1180ff341353c9d52bf548387bfb37"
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
