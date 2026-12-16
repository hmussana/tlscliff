# Formula for hmussana/homebrew-tap.
# Regenerate checksums after each release: python scripts/update_homebrew_sha.py
class Tlscliff < Formula
  desc "Countdown to hard crypto dates across your cloud estate"
  homepage "https://github.com/hmussana/tlscliff"
  version "0.1.4"
  license "MIT"

  # Homebrew rejects a tap if any OS/arch pair has no URL. This Apple silicon
  # archive is that default. Linux x86_64 replaces it below.
  url "https://github.com/hmussana/tlscliff/releases/download/v#{version}/tlscliff-darwin-arm64.tar.gz"
  sha256 "3e72110742b8e42264e5d5fe4dda101dba8a04c049e68ce106b1e2520addaa7e"

  on_macos do
    depends_on arch: :arm64
  end

  on_linux do
    depends_on arch: :x86_64

    on_intel do
      url "https://github.com/hmussana/tlscliff/releases/download/v#{version}/tlscliff-linux-x86_64.tar.gz"
      sha256 "c5e0c8acfb6067cad0a50e6e06eb63ea53d50163559b8aa155aa974cb7276795"
    end
  end

  def install
    bin.install Dir["tlscliff*"].first => "tlscliff"
  end

  test do
    assert_match "tlscliff", shell_output("#{bin}/tlscliff --help")
  end
end
