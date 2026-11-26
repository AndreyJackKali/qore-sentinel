// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title MockTreasuryTarget
/// @notice Realistic bill-payment / settlement target for Foundry integration tests.
contract MockTreasuryTarget {
    uint256 public totalPaid;
    uint256 public paymentCount;
    mapping(bytes32 => uint256) public invoicePaid;

    event InvoiceSettled(bytes32 indexed invoiceId, address indexed payer, uint256 amount);
    event UnauthorizedMethodCalled(address indexed caller);

    function settleInvoice(bytes32 invoiceId) external payable returns (uint256) {
        totalPaid += msg.value;
        paymentCount += 1;
        invoicePaid[invoiceId] += msg.value;
        emit InvoiceSettled(invoiceId, msg.sender, msg.value);
        return paymentCount;
    }

    function dangerousDrain(address payable to) external payable {
        emit UnauthorizedMethodCalled(msg.sender);
        to.transfer(address(this).balance);
    }

    receive() external payable {
        totalPaid += msg.value;
    }
}
