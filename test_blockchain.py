from blockchain import Blockchain
import time

def test_blockchain():
    print("Starting Blockchain Test...")
    
    # Initialize blockchain
    blockchain = Blockchain(difficulty=4)
    print("\n1. Blockchain initialized with difficulty 4")
    
    # Test adding transactions
    print("\n2. Adding test transactions...")
    blockchain.add_transaction("Alice", "Bob", 10.0)
    blockchain.add_transaction("Bob", "Charlie", 5.0)
    blockchain.add_transaction("Charlie", "Alice", 2.5)
    
    # Test mining
    print("\n3. Mining block with transactions...")
    start_time = time.time()
    blockchain.mine_pending_transactions("miner1")
    end_time = time.time()
    print(f"Block mined in {end_time - start_time:.2f} seconds")
    
    # Test balance checking
    print("\n4. Checking balances...")
    print(f"Alice's balance: {blockchain.get_balance('Alice')}")
    print(f"Bob's balance: {blockchain.get_balance('Bob')}")
    print(f"Charlie's balance: {blockchain.get_balance('Charlie')}")
    print(f"Miner's balance: {blockchain.get_balance('miner1')}")
    
    # Test chain validation
    print("\n5. Validating blockchain...")
    is_valid = blockchain.is_chain_valid()
    print(f"Blockchain is valid: {is_valid}")
    
    # Test serialization
    print("\n6. Testing serialization...")
    chain_data = blockchain.to_dict()
    print(f"Chain length: {len(chain_data)}")
    
    # Test deserialization
    print("\n7. Testing deserialization...")
    new_blockchain = Blockchain.from_dict(chain_data)
    print(f"New chain length: {len(new_blockchain.chain)}")
    print(f"New chain is valid: {new_blockchain.is_chain_valid()}")
    
    # Add more transactions and mine again
    print("\n8. Adding more transactions and mining...")
    blockchain.add_transaction("Alice", "Bob", 3.0)
    blockchain.add_transaction("Bob", "Charlie", 1.5)
    blockchain.mine_pending_transactions("miner2")
    
    # Check final balances
    print("\n9. Final balances:")
    print(f"Alice's balance: {blockchain.get_balance('Alice')}")
    print(f"Bob's balance: {blockchain.get_balance('Bob')}")
    print(f"Charlie's balance: {blockchain.get_balance('Charlie')}")
    print(f"Miner1's balance: {blockchain.get_balance('miner1')}")
    print(f"Miner2's balance: {blockchain.get_balance('miner2')}")
    
    # Save blockchain to file
    print("\n10. Saving blockchain to file...")
    import json
    with open('blockchain.json', 'w') as f:
        json.dump(blockchain.to_dict(), f, indent=2)
    print("Blockchain saved to blockchain.json")

if __name__ == "__main__":
    test_blockchain() 