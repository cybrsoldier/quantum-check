# How Quantum Check is built

For people who like to see how it is built. Everything inside the large box is on your computer.

```mermaid
flowchart TB
    you["You<br/>one command"]

    subgraph pc[" "]
        files["Your folder"]
        cli["Command<br/>cmd/quantum-check"]
        code["Code check<br/>code"]
        js["JavaScript reader<br/>separate process with a time limit"]
        web["Website check<br/>web"]
        engine["One shared result<br/>engine"]
        report["Text, JSON and SARIF report<br/>report"]
        cbom["Inventory file<br/>cbom"]
    end

    site["Your website<br/>port 443"]

    you --> cli
    files -->|"read only"| code
    cli --> code
    cli --> web
    code <--> js
    web <-->|"a few connections"| site
    code --> engine
    web --> engine
    engine --> report
    engine --> cbom

    classDef part fill:#e7f5ef,stroke:#386d60,color:#183d30
    classDef outside fill:#fff4dd,stroke:#9e712f,color:#523917
    classDef folder fill:#eaf1ff,stroke:#4969a8,color:#142848
    class cli,code,js,web,engine,report,cbom part
    class you,site outside
    class files folder
```

| Part | Its job |
| --- | --- |
| [`cmd/quantum-check`](../cmd/quantum-check) | Reads your command and options |
| [`code`](../code) | Finds cryptography in code, dependency files, certificates and server settings, and in compiled programs. It turns the calls of a program back into lines of source code, so the same rules read both |
| [`container`](../container) | Reads a container image that is saved as a file or a folder, so that `code` can check what is in it |
| [`web`](../web) | Makes the connections to websites, SSH servers, mail servers and login systems, and only to public addresses |
| [`login`](../login) | Reads the settings and the keys of a login system, and says what its signatures are |
| [`watch`](../watch) | Starts a program that you name, passes its connections on and reads the first message of each side. It also opens the address that says what a visitor offers |
| [`computer`](../computer) | Finds the known programs on this computer, lets each one connect to an address of `watch`, and reads the public keys and settings |
| [`engine`](../engine) | Keeps every finding in one shape, with its place and its reason |
| [`p256`](../p256) | Answers the question about P-256 from the results of the code and website checks |
| [`report`](../report) | Writes the text, JSON and SARIF reports, and the plan with its tasks |
| [`compare`](../compare) | Says what changed between two reports or inventories |
| [`cbom`](../cbom) | Writes the inventory and checks it against the CycloneDX rules |
| [`suppliers`](../suppliers) | Joins the lists of several suppliers and tools into one |
| [`methods`](../methods) | Knows how tools write the names of methods |
| [`fixes`](../fixes) | The guides that `quantum-check fix` prints |
| [`patch`](../patch) | Makes the patch for old TLS, and reads each file again with the change in it |
| [`examples`](../examples) | The made up bookshop |
