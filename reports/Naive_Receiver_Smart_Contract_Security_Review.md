# Naive Receiver — Smart Contract Security Review

**Damn Vulnerable DeFi · Challenge #2 · v4.1.0**  
**Assessment type:** Educational source-code security review  
**Compiler:** Solidity 0.8.25  
**Scope:** `NaiveReceiverPool`, `FlashLoanReceiver`, `Multicall`, `BasicForwarder`  
**Assessment date:** 30 December 2026

> **Scope limitation:** This is an educational review of an intentionally vulnerable training challenge, not a production audit. The report is based on the upstream v4.1.0 source. The exploit paths are explained at source level; Foundry tests were not executed in this environment.

## 1. Executive Summary

The Naive Receiver challenge contains two related authorization weaknesses.

First, the flash-loan pool permits any caller to initiate a loan for the receiver contract, while the receiver callback verifies only that the caller is the pool. The receiver therefore pays a fixed fee even when it did not initiate or consent to the loan. Repeating zero-amount flash loans can consume the receiver's prefunded WETH balance.

Second, the pool supports a trusted forwarder and a multicall function implemented with `delegatecall`. The pool's custom `_msgSender()` reads the final 20 bytes of the current calldata when called through the forwarder. During delegated multicall execution, attacker-controlled inner calldata can supply a different suffix, causing the pool to attribute a withdrawal to an arbitrary depositor.

Together, these flaws undermine receiver-level consent and depositor-level authorization. In the challenge setup, the receiver is funded with 10 WETH and the pool with 1,000 WETH; the fixed flash-loan fee is 1 WETH. These are challenge fixture values, not claims about a deployed protocol.

## 2. Findings Summary

| ID | Severity | Category | Summary |
|---|---|---|---|
| NR-01 | High | Authorization / fee drain | Unrestricted third-party initiation of flash loans charges fees to the receiver without its consent. |
| NR-02 | High | Trusted-forwarder context spoofing | Multicall delegatecall allows attacker-controlled calldata to spoof the effective sender used for withdrawals. |

## 3. Technical Findings

### NR-01 — Unauthorized Flash Loan Fee Drain

**Severity:** High  
**Category:** Authorization / Denial of Service / Unauthorized value extraction  
**Affected components:** `NaiveReceiverPool.flashLoan()` and `FlashLoanReceiver.onFlashLoan()`.

**Root cause.** The pool accepts a caller-supplied receiver and invokes its ERC-3156 callback. The receiver callback checks that `msg.sender` is the pool, but does not bind the operation to an expected initiator or otherwise require receiver consent. The pool charges a fixed 1 WETH fee regardless of the borrowed amount. An untrusted party can repeatedly request a zero-amount loan for the victim receiver; the callback approves repayment of the fee and the pool pulls that fee from the receiver.

**Relevant behavior (simplified):**

```text
pool.flashLoan(receiver, WETH, 0, data)
  -> pool calls receiver.onFlashLoan(...)
  -> receiver accepts because msg.sender == pool
  -> receiver approves amount + fixedFee (1 WETH)
  -> pool transferFrom(receiver, pool, 1 WETH)
```

**Impact.** Repeated calls can drain the receiver's prefunded WETH balance without the receiver initiating any loan or receiving borrowed principal. With the challenge fixture's 10 WETH receiver balance and 1 WETH fixed fee, ten successful zero-amount loans are sufficient to consume that balance, assuming each call succeeds.

**Exploit preconditions.** The attacker can call the pool's public flash-loan function; the receiver has a token balance and approves repayment during its callback; the fixed fee is non-zero. No private key belonging to the receiver is required.

**Remediation.** Require explicit authorization from the receiver for each loan, or enforce an initiator policy in the receiver. A robust receiver should validate the expected pool, token, amount, fee bounds, and an authenticated initiator/operation context. Avoid charging a receiver for a loan it did not authorize. Add tests proving that third-party callers cannot trigger fee-bearing callbacks against an idle receiver.

### NR-02 — Multicall Sender Spoofing Through delegatecall

**Severity:** High  
**Category:** Authorization bypass / trusted-forwarder integration  
**Affected components:** `NaiveReceiverPool._msgSender()`, `Multicall.multicall()`, and `BasicForwarder.execute()`.

**Root cause.** The forwarder appends the authenticated request's `from` address to the outer call data. The pool's custom `_msgSender()` trusts the last 20 bytes whenever `msg.sender` is the trusted forwarder. However, multicall executes each inner payload using `delegatecall`. The delegated call preserves the forwarder as `msg.sender`, but uses the inner payload as `msg.data`. An attacker can therefore append a chosen address to an inner `withdraw()` payload. The pool interprets that suffix as the depositor identity.

**Impact.** A caller with a valid forwarder request can craft a multicall payload that makes a withdrawal appear to come from another address with a recorded deposit. The pool may transfer WETH to an attacker-selected recipient while debiting the victim's internal deposit balance.

## 4. Exploit Walkthrough & Proof-of-Concept Logic

### NR-01 — Fee-drain sequence

1. Identify the pool's fixed flash-loan fee and the receiver's prefunded WETH balance.
2. Call `flashLoan(receiver, WETH, 0, bytes(""))` repeatedly.
3. The receiver callback accepts the pool call and approves repayment of the fixed fee.
4. The pool pulls the fee from the receiver on each call.
5. Stop when the receiver balance is exhausted.

### NR-02 — Sender-context spoof sequence

1. Construct an inner `withdraw(amount, attackerRecipient)` payload.
2. Append the 20-byte address whose deposit balance is to be debited.
3. Place this payload inside the pool's `multicall(bytes[])` request.
4. Submit the outer request through the trusted forwarder with a valid signature from the actual caller.
5. During delegatecall, `msg.sender` remains the forwarder and the inner calldata suffix is interpreted as `_msgSender()`.

**Illustrative Solidity encoding (conceptual):**

```solidity
bytes memory inner = abi.encodePacked(
    abi.encodeCall(pool.withdraw, (amount, payable(attacker))),
    victimAddress
);

bytes[] memory calls = new bytes[](1);
calls[0] = inner;
bytes memory outer = abi.encodeCall(pool.multicall, (calls));
```

The snippet illustrates the calldata-suffix issue; it is not a complete signed-forwarder exploit test. A complete test must build and sign the EIP-712 request expected by the exact v4.1.0 BasicForwarder implementation, preserve the challenge setup, and assert the challenge's recovery-account postconditions.

## 5. Recommended Remediation

**For NR-01:** Bind flash-loan execution to an authenticated initiator or explicit receiver consent. The receiver should reject unexpected initiators and enforce expected loan parameters. Consider a nonce-bound authorization to prevent replay and unintended repeated fees.

**For NR-02:** Do not derive the effective sender from arbitrary trailing calldata during delegated multicall execution. Use a context-aware multicall design that propagates the authenticated sender safely, or implement a trusted-forwarder-aware context mechanism that cannot be overridden by user-controlled inner payloads. Add regression tests for nested calls and malicious calldata suffixes.

## 6. Validation Status & Limitations

Source reviewed: upstream `theredguild/damn-vulnerable-defi`, tag `v4.1.0`, including `NaiveReceiverPool.sol`, `FlashLoanReceiver.sol`, `Multicall.sol`, `BasicForwarder.sol`, and the challenge test harness.

This report does not claim that Foundry tests were executed in this environment, and it does not include a verified passing exploit test or gas measurements. No deployed address, production configuration, independent codebase, automated scanner output, or formal verification was assessed. Confirm behavior by running the exact challenge test suite and a dedicated regression test before treating the PoC as validated.

## 7. References

- [Damn Vulnerable DeFi v4.1.0 — Naive Receiver source](https://github.com/theredguild/damn-vulnerable-defi/tree/v4.1.0/src/naive-receiver/)
- [Naive Receiver challenge test](https://github.com/theredguild/damn-vulnerable-defi/blob/v4.1.0/test/naive-receiver/NaiveReceiver.t.sol)
- [Damn Vulnerable DeFi](https://www.damnvulnerabledefi.xyz/)

---

**Disclaimer:** This document is an educational review of an intentionally vulnerable training challenge. It is not a production audit, certification, or guarantee that all vulnerabilities have been identified. Do not use the challenge code in production.
