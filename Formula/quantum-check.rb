class QuantumCheck < Formula
  desc "Find cryptography that a large quantum computer could break"
  homepage "https://github.com/cybrsoldier/quantum-check"
  url "https://github.com/cybrsoldier/quantum-check/archive/refs/tags/v0.11.1.tar.gz"
  sha256 "a7cab34a70ae56a8cb02e7baf9858f9c1d2a71d1082aff531447d18aa81415b6"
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
