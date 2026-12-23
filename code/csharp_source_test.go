// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestCSharpImportedLibraries(t *testing.T) {
	const using = "using System.Security.Cryptography;\n"
	const bouncy = "using Org.BouncyCastle.Security;\n"
	checkBound(t, "Input.cs", []boundCase{
		{"RSA", using + "class A { void K() { using var rsa = RSA.Create(); } }\n", []string{"2 RSA key_generation at_risk"}},
		{"RSA with a size", using + "class A { object a = RSA.Create(3072); }\n", []string{"2 RSA 3072 key_generation at_risk"}},
		{"small RSA key", using + "class A { object a = RSA.Create(1024); }\n", []string{"2 RSA 1024 key_generation at_risk"}},
		{"given a key", using + "class A { object a = RSA.Create(parameters); object b = ECDsa.Create(parameters); }\n",
			[]string{"2 RSA key_loading at_risk", "2 ECC key_loading at_risk"}},
		{"curve", using + "class A { void K() { using (var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384)) { } } }\n", []string{"2 ECC P-384 key_generation at_risk"}},
		{"agreement", using + "class A { object a = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256); }\n", []string{"2 ECC P-256 key_establishment at_risk"}},
		{"classes", using + "class A {\n object a = new RSACng(2048);\n object b = new ECDiffieHellmanCng();\n object c = new DSACryptoServiceProvider(); }\n",
			[]string{"3 RSA 2048 key_generation at_risk", "4 ECC key_establishment at_risk", "5 DSA key_generation at_risk"}},
		{"full name", "class A { object a = System.Security.Cryptography.ECDsa.Create(); object b = global::System.Security.Cryptography.DSA.Create(); }\n",
			[]string{"1 ECC key_generation at_risk", "1 DSA key_generation at_risk"}},
		{"alias of a class", "using Keys = System.Security.Cryptography.RSA;\nclass A { object a = Keys.Create(2048); }\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"alias of the namespace", "using C = System.Security.Cryptography;\nclass A { object a = C.RSA.Create(); }\n", []string{"2 RSA key_generation at_risk"}},
		{"global using", "global using System.Security.Cryptography;\nclass A { object a = RSA.Create(); }\n", []string{"2 RSA key_generation at_risk"}},
		{"using in a namespace", "namespace Shop {\n using System.Security.Cryptography;\n class A { object a = RSA.Create(); } }\n", []string{"3 RSA key_generation at_risk"}},
		{"using statements", using + "class A { void K() {\n using RSA rsa = RSA.Create(2048);\n using (RSA other = RSA.Create()) { } } }\n",
			[]string{"3 RSA 2048 key_generation at_risk", "4 RSA key_generation at_risk"}},
		{"spread over lines", using + "class A { object a = RSA\n    .Create( // size\n        4096); }\n", []string{"2 RSA 4096 key_generation at_risk"}},
		{"hashes stay unknown", using + "class A { object a = MD5.Create(); object b = SHA1.HashData(data); object c = new SHA1Managed(); }\n",
			[]string{"2 MD5 unknown unknown", "2 SHA-1 unknown unknown", "2 SHA-1 unknown unknown"}},
		{"old hashes in a MAC", using + "class A {\n object a = new HMACSHA1(key);\n object b = HMACMD5.HashData(key, data);\n object c = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, key);\n object d = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);\n object e = IncrementalHash.CreateHash(HashAlgorithmName.MD5); }\n",
			[]string{"3 SHA-1 mac at_risk", "4 MD5 mac at_risk", "5 SHA-1 mac at_risk", "7 MD5 unknown unknown", "6 SHA-256 hash unknown"}},
		{"new methods", using + "class A {\n object a = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);\n object b = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa87, bytes);\n object c = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_256f);\n object d = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss);\n object e = MLKem.ImportFromPem(pem);\n object f = MLDsa.GenerateKey(algorithm); }\n",
			[]string{"3 ML-KEM 1024 key_generation unknown", "4 ML-DSA 87 key_loading unknown", "5 SLH-DSA SHA2-256f key_generation unknown",
				"6 ML-DSA 44 key_generation unknown", "7 ML-KEM key_loading unknown", "8 ML-DSA key_generation unknown"}},
		{"beside ML-KEM", using + "class A { object a = ECDiffieHellman.Create(); object b = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); }\n",
			[]string{"2 ECC key_establishment unknown", "2 ML-KEM 768 key_generation unknown"}},
		{"Bouncy Castle by name", bouncy + "class A {\n object a = GeneratorUtilities.GetKeyPairGenerator(\"RSA\");\n object b = SignerUtilities.GetSigner(\"SHA1withECDSA\");\n object c = AgreementUtilities.GetBasicAgreement(\"ECDH\");\n object d = CipherUtilities.GetCipher(\"RSA/NONE/OAEPPadding\");\n object e = SignerUtilities.GetSigner(name); }\n",
			[]string{"3 RSA key_generation at_risk", "4 ECC signature at_risk", "4 SHA-1 signature at_risk", "5 ECC key_establishment at_risk", "6 RSA unknown at_risk", "7 signature unknown"}},
		{"Bouncy Castle classes", "using Org.BouncyCastle.Crypto.Generators;\nusing Org.BouncyCastle.Crypto.Signers;\nusing Org.BouncyCastle.Crypto.Agreement;\nclass A { object a = new RsaKeyPairGenerator(); object b = new Ed25519Signer(); object c = new X25519Agreement(); }\n",
			[]string{"4 RSA key_generation at_risk", "4 Ed25519 signature at_risk", "4 X25519 key_establishment at_risk"}},

		{"no using", "class A { object a = RSA.Create(); object b = MD5.Create(); }\n", []string{"1 RSA unknown unknown", "1 MD5 unknown unknown"}},
		{"no using, a class", "class A { object a = new RSACng(); }\n", nil},
		{"its own class", "namespace Shop;\npublic class RSA { public static RSA Create() => new(); }\nclass B { object a = RSA.Create(); }\n", nil},
		{"its own class beside the library", using + "record RSA(int Size);\nclass A { object a = RSA.Create(); }\n", []string{"3 RSA key_generation unknown"}},
		{"an alias to another class", using + "using RSA = Shop.Keys.RSA;\nclass A { object a = RSA.Create(); }\n", []string{"3 RSA key_generation unknown"}},
		{"a method of its own", using + "class A { static RSA Create(int bits) => null; void B() { Create(2048); RSACng(1); } }\n", nil},
		{"comments, strings and directives", using + "#region RSA.Create()\n#if DEBUG // RSA.Create()\n#endif\n" +
			"class A { // RSA.Create();\n /* RSA.Create(); */\n string a = \"RSA.Create()\"; string b = @\"C:\\keys\\\"; string c = @\"say \"\"RSA.Create()\"\" here\";\n" +
			" string d = \"\"\"\n  RSA.Create()\n  \"\"\"; string e = $\"{x}RSA.Create()\"; string f = $@\"\"\"\"; char g = '\"';\n" +
			" string h = \"\"\"\" a \"\"\" RSA.Create() \"\"\"\"; object i = DSA.Create(); }\n",
			[]string{"11 DSA key_generation at_risk"}},
	})
}

func TestNuGetPackages(t *testing.T) {
	folder := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("Shop/Shop.csproj", `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />
    <PackageReference Include="system.identitymodel.tokens.jwt"><Version>[7.0.0, )</Version></PackageReference>
    <PackageReference Include="NSec.Cryptography" Version="[24.4.0]" />
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
    <PackageReference Include="jose-jwt" Version="$(JoseVersion)" />
  </ItemGroup>
</Project>`)
	write("Old/Old.csproj", `<?xml version="1.0" encoding="utf-8"?>
<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup><PackageReference Include="Portable.BouncyCastle" Version="1.9.0" /></ItemGroup>
</Project>`)
	write("Directory.Packages.props", `<Project>
  <ItemGroup>
    <PackageVersion Include="Microsoft.Bcl.Cryptography" Version="10.0.0" />
    <PackageVersion Include="Serilog" Version="4.0.0" />
  </ItemGroup>
  <ItemGroup><PackageReference Update="BCrypt.Net-Next" VersionOverride="4.0.3" /></ItemGroup>
</Project>`)
	write("Legacy/packages.config", `<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="BouncyCastle" version="1.8.9" targetFramework="net48" />
  <package id="EntityFramework" version="6.4.4" targetFramework="net48" />
</packages>`)
	write("Shop/packages.lock.json", `{"version": 2, "dependencies": {
  "net8.0": {"BouncyCastle.Cryptography": {"type": "Direct", "requested": "[2.4.0, )", "resolved": "2.4.0"},
             "Sodium.Core": {"type": "Transitive", "resolved": "1.3.5"}},
  "net9.0": {"BouncyCastle.Cryptography": {"type": "Direct", "requested": "[2.4.0, )", "resolved": "2.4.0"},
             "Sodium.Core": {"type": "Transitive", "resolved": "1.4.0"}}}}`)
	write("Broken/Broken.csproj", "<Project><ItemGroup><PackageReference Include=")
	run := engine.NewRun("code", "synthetic", "test")
	options := Defaults()
	options.ShowPaths = true
	if err := Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, item := range run.Observations {
		got = append(got, strings.Join(strings.Fields(fmt.Sprintf("%s %s %s %s %s %s", item.Locator, item.Source, item.Package, item.Version, item.Relation, item.Result)), " "))
	}
	slices.Sort(got)
	want := []string{
		"Directory.Packages.props nuget_project bcrypt.net-next 4.0.3 declared unknown",
		"Directory.Packages.props nuget_project microsoft.bcl.cryptography 10.0.0 declared unknown",
		"Legacy/packages.config nuget_packages_config bouncycastle 1.8.9 declared unknown",
		"Old/Old.csproj nuget_project portable.bouncycastle 1.9.0 declared unknown",
		"Shop/Shop.csproj nuget_project bouncycastle.cryptography 2.4.0 declared unknown",
		"Shop/Shop.csproj nuget_project nsec.cryptography 24.4.0 declared unknown",
		"Shop/Shop.csproj nuget_project system.identitymodel.tokens.jwt >=7.0.0 declared unknown",
		"Shop/Shop.csproj nuget_project jose-jwt declared unknown",
		"Shop/packages.lock.json nuget_lockfile bouncycastle.cryptography 2.4.0 lockfile_recorded unknown",
		"Shop/packages.lock.json nuget_lockfile sodium.core 1.3.5 lockfile_recorded unknown",
		"Shop/packages.lock.json nuget_lockfile sodium.core 1.4.0 lockfile_recorded unknown",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(run.Coverage.Skipped) != 1 || !strings.Contains(fmt.Sprint(run.Coverage.Skipped), "invalid MSBuild project XML") {
		t.Errorf("skipped: %+v", run.Coverage.Skipped)
	}
}

func TestNuGetVersions(t *testing.T) {
	for text, want := range map[string]string{
		"2.4.0": "2.4.0", " 2.* ": "2.*", "[2.4.0]": "2.4.0", "[2.4.0, )": ">=2.4.0", "(2.4.0,)": ">2.4.0",
		"[1.0,2.0)": ">=1.0, <2.0", "(,3.0]": "<=3.0", "(1.0)": "", "[": "[", "$(Version)": "$(Version)",
	} {
		if got := nugetVersion(text); got != want {
			t.Errorf("%q gave %q, want %q", text, got, want)
		}
	}
}
