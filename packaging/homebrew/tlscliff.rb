# Formula for hmussana/homebrew-tap.
# Regenerate checksums after each release: python scripts/update_homebrew_sha.py
class Tlscliff < Formula
  desc "Countdown to hard crypto dates across your cloud estate"
  homepage "https://github.com/hmussana/tlscliff"
  version "0.1.1"
  license "MIT"

  # Homebrew rejects a tap if any OS/arch pair has no URL. This Apple silicon
  # archive is that default. Linux x86_64 replaces it below.
  url "https://github.com/hmussana/tlscliff/releases/download/v#{version}/tlscliff-darwin-arm64.tar.gz"
  sha256 "833fe39c91beb2754ef8575acbcc61ffe6236d7117cc2f5ba8a11470068c557e"

  on_macos do
    depends_on arch: :arm64
  end

  on_linux do
    depends_on arch: :x86_64

    on_intel do
      url "https://github.com/hmussana/tlscliff/releases/download/v#{version}/tlscliff-linux-x86_64.tar.gz"
      sha256 "56faf2b5695cefc16f20ef8eeb987bfc193629a5fb17791b2708508448021ee6"
    end
  end

  def install
    bin.install Dir["tlscliff*"].first => "tlscliff"
  end

  test do
    assert_match "tlscliff", shell_output("#{bin}/tlscliff --help")
  end
end
