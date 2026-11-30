# Blockchain-Enhanced Network Scanning and Monitoring (BENSAM) Framework

Reference prototype for the Blockchain-Enhanced Network Scanning and Monitoring (BENSAM) Framework, published in *Blockchains* (MDPI), 2025.

> **Status: conceptual prototype (2025).** This repository demonstrates the BENSAM Framework pipeline and its policy rules on a fixed set of sample devices and traffic records. It does not scan a live network, and it does not run on a blockchain network. The blockchain layer is represented by a logging stub and a standalone Go program that mirrors the smart contract rules. See [What is implemented](#what-is-implemented) for details.
>
> The follow-on work, the **Blockchain-Enhanced Network Scanning and Monitoring (BENSAM) Tool** (2026), is a separate implementation. Its implementation and manuscript are under revision, and it is not part of this repository.

## Authors

- **Syed Wasif Abbas Hamdani** (first author)
- **Kamran Ali**
- **Dr. Zia Muhammad**, Assistant Professor, University of Jamestown, North Dakota, USA (mentor and corresponding author)

## The idea

Security policies are easy to write and hard to verify. Firewalls get disabled, unauthorized devices join the network, and devices talk to places they should not. A compliance report is only as trustworthy as the evidence behind it, so the BENSAM Framework asks how scan and policy evidence can be recorded in a way that a third party can later verify.

The BENSAM Framework proposes four layers:

1. **Network scanning agents** discover devices and observe traffic.
2. **A logging and event aggregation layer** keeps the full records off-chain and prepares a hash, metadata and a reference ID for each record.
3. **A blockchain layer (Hyperledger Fabric)** orders and commits those references, and chaincode (smart contracts) evaluates policy rules.
4. **A monitoring and audit layer** retrieves records, recomputes their hashes and checks them against the on-chain references.

![BENSAM Framework architecture](BENSAM.png)

## What is implemented

| Component | In this repository | Status |
|---|---|---|
| Pipeline (scan, profile, traffic, policy, report) | `core.py` | Implemented, runs end to end |
| Network scanning | `core.py`, `network_scan()` | Simulated: four fixed sample devices |
| Traffic monitoring | `core.py`, `traffic_monitoring()` | Simulated: four fixed sample flows |
| Policy rules (Laptop, Printer, Router, IoT) | `audit.py`, `SmartContract` | Implemented in Python as rule-based checks |
| Smart contract | `chaincode/bensam.go` | Standalone Go program with the same rules; not yet packaged as Fabric chaincode |
| Blockchain logging | `audit.py`, `BlockchainAudit` | Stub: events are printed, not hashed or committed |
| Off-chain store and hash verification | (none) | Not implemented in this prototype |
| JSON compliance report | `core.py`, `generate_reports()` | Implemented |
| Abstract interfaces | `interfaces.py` | Defined, not yet used by `core.py` |

### Policy rules in the prototype

- **Printer:** flagged for unauthorized external communication.
- **Laptop:** must run an approved OS (Windows 11 or Ubuntu 22.04).
- **Router:** must have an address in the internal range (`192.168.x.x`).
- **IoT:** flagged for an open port.

These rules are illustrative. They show where organization-specific policy would plug in, not a complete policy set.

## Project structure

```
BENSAM-Framework/
├── core.py           # Pipeline: scan, profile, traffic, policy, report
├── audit.py          # In-memory database, blockchain logging stub, policy rules
├── interfaces.py     # Abstract interfaces for future extension
├── chaincode/
│   └── bensam.go     # Go version of the policy rules
├── output/
│   └── bensam_report_20251030_140037.json   # Sample report
├── test_core.py      # pytest tests
├── BENSAM.png        # Architecture figure
├── requirements.txt
└── LICENSE
```

## Running it

Requires Python 3.9 or later.

```bash
git clone https://github.com/swhamdani/BENSAM-Framework.git
cd BENSAM-Framework
pip install -r requirements.txt
python core.py
```

The run prints each step and writes a report named `bensam_report_<timestamp>.json` to the current directory. With the sample data, it reports 4 devices and 2 policy violations (the printer and the IoT camera). A sample report is in `output/`.

To run the Go version of the policy rules:

```bash
cd chaincode
go run bensam.go
```

## Tests

```bash
pytest -v
```

The tests check each policy rule and confirm that a full run produces a report with the expected device and violation counts.

## Roadmap

These are directions, not features of this repository:

- Replace the simulated scan with real scanner input (for example Nmap and OpenVAS results).
- Hash each record, keep it in an off-chain store, and commit the hash and reference ID to a Hyperledger Fabric network.
- Package the policy rules as Fabric chaincode.
- Implement the audit layer's verification step: recompute hashes and detect altered or missing records.
- Wire `core.py` to the abstract interfaces so scanners, stores and ledgers can be swapped.

## Citation

If you use this work, please cite:

S. W. A. Hamdani, K. Ali, and Z. Muhammad, "Blockchain-Enhanced Network Scanning and Monitoring (BENSAM) Framework," *Blockchains*, vol. 4, no. 1, art. 1, 2025. DOI: [10.3390/blockchains4010001](https://doi.org/10.3390/blockchains4010001)

```bibtex
@article{hamdani2025bensam,
  author  = {Hamdani, Syed Wasif Abbas and Ali, Kamran and Muhammad, Zia},
  title   = {Blockchain-Enhanced Network Scanning and Monitoring ({BENSAM}) Framework},
  journal = {Blockchains},
  volume  = {4},
  number  = {1},
  pages   = {1},
  year    = {2025},
  doi     = {10.3390/blockchains4010001}
}
```

The BENSAM Framework was also presented at the DNSSEC and Security Workshop, ICANN87 (remote presentation), 21 October 2026.

## Contact

Syed Wasif Abbas Hamdani

- Website: https://swhamdani.github.io/
- Google Scholar: https://scholar.google.com/citations?user=LyV-tMEAAAAJ&hl=en
- LinkedIn: https://www.linkedin.com/in/wasifhamdani/
- ORCID: https://orcid.org/0000-0003-1015-1104

## License

MIT License. See [LICENSE](LICENSE).
