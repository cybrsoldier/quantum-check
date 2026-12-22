class QuantumCheck < Formula
  desc "Find cryptography that a large quantum computer could break"
  homepage "https://github.com/cybrsoldier/quantum-check"
  url "https://github.com/cybrsoldier/quantum-check/archive/refs/tags/v0.13.0.tar.gz"
  sha256 "d7e20e5a31f8a5c5d13448e8bfd3196e6a848f473ea03f0e7ad8f6f9d466ab04"
  license "Apache-2.0"

  depends_on "go" => :build

  deny_network_access!

  def fetch
    system "go", "mod", "download"
  end

  def install
    system "go", "build", *std_go_args, "./cmd/quantum-check"
    pkgshare.install "examples"
  end

  test do
    assert_match "quantum-check #{version}", shell_output("#{bin}/quantum-check version")
    (testpath/"nginx.conf").write "ssl_protocols TLSv1.1;\n"
    assert_match "legacy TLS", shell_output("#{bin}/quantum-check code #{testpath}")
    (testpath/"app.js").write "const c = require('crypto');\nc.generateKeyPairSync('rsa', {});\n"
    assert_match "RSA", shell_output("#{bin}/quantum-check code #{testpath}")
  end
end
