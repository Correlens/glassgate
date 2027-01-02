# Formula for Correlens/homebrew-tap (Formula/glasstap.rb).
# Refresh SHA-256 values from the GitHub Release `SHA256SUMS` asset on each release.
class Glasstap < Formula
  desc "Per-process L7 egress inspector, secret-redacting proxy, AI/MCP decoder, and File Vault"
  homepage "https://correlens.github.io/glasstap/"
  version "0.6.2"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-arm64.tar.gz"
      sha256 "e4933759c586db8e1f72b382c49e74189ace4372104fdca3ca58ec7a273f1b63"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-x86_64.tar.gz"
      sha256 "0dc9927e799919ff873f42e160b091a2c559ab6c2f30d6d402c30842f9deda0e"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-arm64.tar.gz"
      sha256 "8b10abaa9a37dabb5eb01f74d3ce8562d634eeb7d6c2c30ef2344ffe73242a37"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-x86_64.tar.gz"
      sha256 "a80bc067d9aa584df5a7c5843a019ecf8725651474eba71c195029e770d86cc1"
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
