# Blockchain Demonstration

A small, local Flask demo that lets you create wallets, sign sample transactions, mine blocks, and inspect the resulting chain. It is intended to illustrate the flow of a blockchain, not to hold real funds or connect to a public network.

## Run locally

You need Python 3 and two terminals. From the repository root, create a virtual environment and install the Python dependencies:

    python -m venv .venv
    .venv\Scripts\Activate.ps1       # PowerShell on Windows
    python -m pip install -r requirements.txt

On macOS or Linux, activate with source .venv/bin/activate instead. Start the node in the first terminal:

    python blockchain/blockchain.py

Start the wallet/client app in the second terminal, using the same virtual environment:

    python blockchain_client/blockchain_client.py

Open http://127.0.0.1:6060 for the client and http://127.0.0.1:5001 for the node. Both apps bind to your local machine by default.

## Try the demo

1. In the client, select **Wallet Generator** and generate two sample wallets. Keep their public and private keys in your local session.
2. Select **Make Transaction**. Use the first wallet as sender, the second wallet as recipient, and the node URL http://127.0.0.1:5001. Sign and submit a sample amount.
3. Open the node at http://127.0.0.1:5001 and mine a block. The node includes the pending transaction and a demo mining reward.
4. Return to the client and select **View Transactions** to inspect the chain.

The node stores its chain in memory; restarting it resets the demo. You can launch extra nodes with the --port option and use the node's **Configure** page to register their addresses.

## What this demonstrates

- RSA keys and signed sample transactions
- Pending transactions, blocks, hashes, and a simplified proof-of-work loop
- A node view, a wallet/client view, and optional multiple local nodes

This is teaching code with deliberately low mining difficulty and legacy cryptography. Never use real private keys or real assets with it.

## Screenshots

![Wallet generator](https://i.imgur.com/CBihcD3.png)
![Transaction form](https://i.imgur.com/rA9buH5.png)
![Node view](https://i.imgur.com/vDMdN5Z.png)
