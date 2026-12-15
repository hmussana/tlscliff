# Formula for hmussana/homebrew-tap.
# Regenerate checksums after each release: python scripts/update_homebrew_sha.py
class Tlscliff < Formula
  desc "Countdown to hard crypto dates across your cloud estate"
  homepage "https://github.com/hmussana/tlscliff"
  version "0.1.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/hmussana/tlscliff/releases/download/v#{version}/tlscliff-darwin-arm64.tar.gz"
      sha256 "PLACEHOLDER_DARWIN_ARM64"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/hmussana/tlscliff/releases/download/v#{version}/tlscliff-linux-x86_64.tar.gz"
      sha256 "PLACEHOLDER_LINUX_X86_64"
    end
  end

  def install
    bin.install Dir["tlscliff*"].first => "tlscliff"
  end

  test do
    assert_match "tlscliff", shell_output("#{bin}/tlscliff --help")
  end
end
