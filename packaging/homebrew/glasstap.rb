# Template formula for Correlens/homebrew-tap (Formula/glasstap.rb).
# Activate after P1 rename to Correlens/glasstap and replace UPDATE_SHA256_* on release.
class Glasstap < Formula
  desc "Per-process L7 egress inspector, secret-redacting proxy, and AI/MCP decoder"
  homepage "https://correlens.github.io/glasstap/"
  version "0.5.9"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-arm64.tar.gz"
      sha256 "UPDATE_SHA256_MACOS_ARM64"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-macos-x86_64.tar.gz"
      sha256 "UPDATE_SHA256_MACOS_X86_64"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-arm64.tar.gz"
      sha256 "UPDATE_SHA256_LINUX_ARM64"
    else
      url "https://github.com/Correlens/glasstap/releases/download/v#{version}/glasstap-v#{version}-linux-x86_64.tar.gz"
      sha256 "UPDATE_SHA256_LINUX_X86_64"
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
