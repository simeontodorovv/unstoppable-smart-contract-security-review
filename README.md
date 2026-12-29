# Unstoppable — Smart Contract Security Review

Educational security review of the **Unstoppable** flash-loan pool challenge from [Damn Vulnerable DeFi](https://www.damnvulnerabledefi.xyz/).

## Finding

| ID | Severity | Category | Summary |
|---|---|---|---|
| UD-01 | High | Denial of Service / accounting invariant | An unsolicited ERC-20 transfer can desynchronize the pool's internal accounting from its token balance and cause flash-loan calls to revert. |

## Report

The full three-page review is available in `reports/Unstoppable_Smart_Contract_Security_Review.pdf`.

## Scope and limitations

This is an educational review of the original challenge pattern, not a production audit. No exact repository commit, deployed contract address, compiler configuration, or complete source bundle was supplied. The review does not include automated testing or formal verification. Verify the exact implementation before applying the finding to any deployment.

## References

- [Damn Vulnerable DeFi — Unstoppable](https://www.damnvulnerabledefi.xyz/)
- [Dalton Sweeney — Damn Vulnerable DeFi: Unstoppable](https://daltyboy11.github.io/damn-vulnerable-defi-unstoppable/)
- [Vyorkin — CTF walkthrough](https://vyorkin.org/posts/ctf-walkthrough-damn-vulnerable-defi-1-unstoppable/)
- [Secure Contracts / Echidna — Exercise 6](https://secure-contracts.com/program-analysis/echidna/exercises/Exercise-6.html)

## Disclaimer

The report documents an intentionally vulnerable training challenge. It is not evidence of a live exploit against a production protocol and must not be interpreted as a comprehensive security assessment.