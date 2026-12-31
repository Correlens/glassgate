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
      sha256 "7d68e5cee0a45ae92c49385968411a07599d4565c9658842dad7a44c71c6d926"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-x86_64.tar.gz"
      sha256 "1db5ae22d6eb830bd58ab3ed78c101f95e0f9e338f59966c8cd8c0b696610a93"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-arm64.tar.gz"
      sha256 "d6a929a5ef6aecf4f34a134ebb16f3975750c3a4f9e36f788d93c37a9ab65670"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-x86_64.tar.gz"
      sha256 "40762d0994b967cd7b6cb64696ba91c3c57648c86e2dadb277aa1a7f07eaed51"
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
