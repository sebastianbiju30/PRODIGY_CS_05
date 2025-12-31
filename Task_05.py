import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
import sys

def packet_callback(packet):
    """
    Processes each captured packet to extract and display IP, 
    Protocol, and Payload information.
    """
    # Check if the packet has an IP layer (Network Layer)
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol = packet[IP].proto

        # Map protocol numbers to names for better readability
        proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
        proto_name = proto_map.get(protocol, f"Other ({protocol})")

        print(f"\n[+] Packet: {src_ip} -> {dst_ip} | Protocol: {proto_name}")

        # Check for Payload (Application Layer data)
        if packet.haslayer(scapy.Raw):
            try:
                # Load the raw bytes
                payload = packet[scapy.Raw].load
                # Decode bytes to text, ignoring non-ASCII characters to prevent crashes
                decoded_data = payload.decode('utf-8', 'ignore')
                
                # Clean up the string (remove extra newlines for display)
                clean_data = " ".join(decoded_data.split())
                
                if clean_data:
                    print(f"    Payload: {clean_data[:100]}...") # Show first 100 characters
                else:
                    print("    Payload: [Non-Textual Data]")
            except Exception:
                print("    Payload: [Byte Data - Unable to decode]")

def start_sniffing(packet_count=0):
    """
    Starts the Scapy sniffer.
    packet_count: 0 for continuous, or a specific number to stop after X packets.
    """
    print(f"\n[*] Initializing capture...")
    print("[*] Monitoring network traffic. Press Ctrl+C to stop.")
    
    try:
        # store=0 ensures we don't use up RAM by keeping every packet in memory
        scapy.sniff(store=0, prn=packet_callback, count=packet_count)
    except PermissionError:
        print("\n[!] ERROR: You must run this script as Administrator/Root.")
        sys.exit()
    except Exception as e:
        print(f"\n[!] An unexpected error occurred: {e}")

def main():
    while True:
        print("\n" + "="*40)
        print("   PRODIGY INFOTECH: PACKET ANALYZER   ")
        print("="*40)
        print("1. Start Continuous Sniffing")
        print("2. Capture Specific Number of Packets")
        print("3. Exit")
        
        choice = input("\nSelect an option (1-3): ")

        if choice == '1':
            try:
                start_sniffing(0)
            except KeyboardInterrupt:
                print("\n[!] Capture stopped by user.")
        
        elif choice == '2':
            try:
                count = int(input("Enter number of packets to capture: "))
                start_sniffing(count)
                print(f"\n[*] Finished capturing {count} packets.")
            except ValueError:
                print("[!] Please enter a valid number.")
            except KeyboardInterrupt:
                print("\n[!] Capture stopped by user.")

        elif choice == '3':
            print("Exiting. Secure your network!")
            break
        else:
            print("[!] Invalid selection. Try again.")

if __name__ == "__main__":
    main()