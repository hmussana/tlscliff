# Formula for hmussana/homebrew-tap.
# Regenerate checksums after each release: python scripts/update_homebrew_sha.py
class Tlscliff < Formula
  desc "Countdown to hard crypto dates across your cloud estate"
  homepage "https://github.com/hmussana/tlscliff"
  version "0.1.3"
  license "MIT"

  # Homebrew rejects a tap if any OS/arch pair has no URL. This Apple silicon
  # archive is that default. Linux x86_64 replaces it below.
  url "https://github.com/hmussana/tlscliff/releases/download/v#{version}/tlscliff-darwin-arm64.tar.gz"
  sha256 "48e7a88742d085cbd6da48a3198f71c8157422fd9ab6be4c07e71e0bd9a6c293"

  on_macos do
    depends_on arch: :arm64
  end

  on_linux do
    depends_on arch: :x86_64

    on_intel do
      url "https://github.com/hmussana/tlscliff/releases/download/v#{version}/tlscliff-linux-x86_64.tar.gz"
      sha256 "3258def240569ce6b1d302d64b8e23a77523ed3648e793af587e03d7d0adc67f"
    end
  end

  def install
    bin.install Dir["tlscliff*"].first => "tlscliff"
  end

  test do
    assert_match "tlscliff", shell_output("#{bin}/tlscliff --help")
  end
end
