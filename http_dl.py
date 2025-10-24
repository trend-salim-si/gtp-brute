import socket
import queue
from scapy.all import *
from scapy.contrib.gtp import *

SERVER_IP = "10.45.0.2"
SERVER_PORT = 80
MY_IP = "192.168.56.130"
GTP_DST_IP = "192.168.56.120"
request = b"GET / HTTP/1.1\r\nHost: " + SERVER_IP.encode() + b"\r\n\r\n"

TEID = 3

GTP_TYPE = 255
GTP_DST_PORT = 2152
TCP_SRC_PORT = RandNum(1024, 65535).__int__()
sseq = RandInt().__int__()

# Raw socket for Tx
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)

# Create a queue to share received packet information b/w Rx and Tx threads
packet_info_queue = queue.Queue()
tcp_state = 0

# Define a function to make a TCP SYN packet with the given source and destination IP and port
def make_tcp_syn_packet(src_ip, dst_ip, dst_port, TCP_SRC_PORT, seq):
    # Create an IP header with the source and destination IP addresses
    ip_header = IP(src=src_ip, dst=dst_ip)
    # Create a TCP header with the destination port and random source port and sequence number
    tcp_header = TCP(dport=dst_port, sport=TCP_SRC_PORT, seq=seq)
    # Set the SYN flag to 1 in the TCP header
    tcp_header.flags = "S"
    # Return the IP header and TCP header as a packet
    return ip_header / tcp_header, TCP_SRC_PORT

# Define a function to make a TCP ACK packet with the given source and destination IP and port, and the given sequence and acknowledgment numbers
def make_tcp_ack_packet(src_ip, dst_ip, tcp_src_port, ack_num, seq_num):
    # Create an IP header with the source and destination IP addresses
    ip_header = IP(src=src_ip, dst=dst_ip)
    # Create a TCP header with the source and destination ports, and the sequence and acknowledgment numbers
    tcp_header = TCP(sport=tcp_src_port, dport=SERVER_PORT, seq=seq_num, ack=ack_num)
    # Set the ACK flag to 1 in the TCP header
    tcp_header.flags = "A"
    # Return the IP header and TCP header as a packet
    return ip_header / tcp_header

# Define a function to make a TCP FIN-ACK packet with the given source and destination IP and port, and the given sequence and acknowledgment numbers
def make_tcp_fin_ack_packet(src_ip, dst_ip, tcp_src_port, ack_num, seq_num):
    # Create an IP header with the source and destination IP addresses
    ip_header = IP(src=src_ip, dst=dst_ip)
    # Create a TCP header with the source and destination ports, and the sequence and acknowledgment numbers
    tcp_header = TCP(sport=tcp_src_port, dport=SERVER_PORT, seq=seq_num, ack=ack_num)
    # Set the FIN and ACK flags to 1 in the TCP header
    tcp_header.flags = "FA"
    # Return the IP header and TCP header as a packet
    return ip_header / tcp_header

def make_gtp_packet(payload):
    # Create a GTP header with the appropriate fields
    gtp_header = Raw(b"\x30" + bytes([GTP_TYPE]) + struct.pack(">H", len(payload)) + struct.pack(">I", TEID))
    # Add the payload as the payload of the GTP header
    gtp_packet = gtp_header / payload
    # Create an outer IP header with the outer source and destination IP addresses
    outer_ip_header = IP(src=MY_IP, dst=GTP_DST_IP)

    # Create an outer UDP header
    # Even if each GTP pkt is sent from different random source ports, packet-core 
    # faithfully forwards them all to gNB, and connection succeeds.
    #outer_udp_header = UDP(dport=GTP_DST_PORT, sport=RandNum(1024, 65535))

    #For now use 2152 as dst and src
    outer_udp_header = UDP(dport=GTP_DST_PORT, sport=GTP_DST_PORT)

    # Add the GTP packet as the payload of the outer UDP header
    outer_udp_packet = outer_udp_header / gtp_packet

    # Add the outer IP header as the layer before the outer UDP packet
    final_packet = outer_ip_header / outer_udp_packet

    # Return the GTP packet
    return final_packet

# Function to handle receiving packets
def receive_thread(tcp_src_port):
    global seq_num, ack_num, MY_IP
    print(f"in receive_thread {MY_IP}:{tcp_src_port}")
    rx_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    rx_sock.bind((MY_IP, tcp_src_port))
    try:
     while True:
         packet_data, _ = rx_sock.recvfrom(4096)
         packet = IP(packet_data)
         # Parse the packet data and extract necessary information
         ip_header = packet_data[:20]

         ip_header_length = (ip_header[0] & 0x0F) * 4
         tcp_header = packet_data[ip_header_length:ip_header_length+20]
         tcp_header_length = ((tcp_header[12] >> 4) & 0x0F) * 4
         payload_offset = ip_header_length + tcp_header_length
         payload = packet_data[payload_offset:]

         src_port = struct.unpack("!H", tcp_header[0:2])[0]
         dst_port = struct.unpack("!H", tcp_header[2:4])[0]
         
         # Process the packet data as neededa
         if dst_port == tcp_src_port:
             seq_num = struct.unpack("!I", tcp_header[4:8])[0]
             ack_num = struct.unpack("!I", tcp_header[8:12])[0]
             # Extract TCP flags from the header
             tcp_flags = struct.unpack("!B", tcp_header[13:14])[0]
             fin_flag = (tcp_flags >> 0) & 1
             syn_flag = (tcp_flags >> 1) & 1
             rst_flag = (tcp_flags >> 2) & 1
             psh_flag = (tcp_flags >> 3) & 1
             ack_flag = (tcp_flags >> 4) & 1
             urg_flag = (tcp_flags >> 5) & 1

             print(f"Received packet from src port {src_port}, dst port {dst_port}, seq num {seq_num}, ack num {ack_num}, payload len {len(payload)}")
             #print(f"Flags: FIN={fin_flag}, SYN={syn_flag}, RST={rst_flag}, PSH={psh_flag}, ACK={ack_flag}, URG={urg_flag}")
             #payload_ascii = payload.decode("ascii", errors="replace")
             #print(f"{payload_ascii}")
             # Put the received packet information in the queue
             if seq_num != 0:
                 packet_info_queue.put((seq_num, ack_num, len(payload), tcp_flags))

    finally:
        rx_sock.close()  # Close the socket when the thread exits

# Function to handle sending packets
def send_thread(tcp_src_port, packet_info_queue, tx_sock, sseq):
    global GTP_DST_IP, tcp_state
    try:
        while True:
            # Get packet information from the queue
            seq_num, ack_num, payload_len, tcp_flags = packet_info_queue.get()

            fin_flag = (tcp_flags >> 0) & 1
            syn_flag = (tcp_flags >> 1) & 1
            rst_flag = (tcp_flags >> 2) & 1
            psh_flag = (tcp_flags >> 3) & 1
            ack_flag = (tcp_flags >> 4) & 1
            urg_flag = (tcp_flags >> 5) & 1

            if rst_flag == 1:
                break

            if fin_flag == 1:
                print(f"Sending FIN-ACK {seq_num}, {ack_num}")
                tcp_packet = make_tcp_fin_ack_packet(MY_IP, SERVER_IP, tcp_src_port, seq_num+1, ack_num)
                gtp_packet = make_gtp_packet(tcp_packet)
                tx_sock.sendto(bytes(gtp_packet), (GTP_DST_IP, 0))
                print(f"Sent TCP packet with seq num {seq_num + payload_len}, ack num {ack_num}")
                tcp_state = 3

            elif(tcp_state == 1) and (syn_flag == 1) and (ack_flag == 1):
                print("Got SYN-ACK, send ACK")
                tcp_packet = make_tcp_ack_packet(MY_IP, SERVER_IP, tcp_src_port, seq_num + 1, ack_num)
                tcp_state = 2
                gtp_packet = make_gtp_packet(tcp_packet)
                tx_sock.sendto(bytes(gtp_packet), (GTP_DST_IP, 0))

                tcp_packet = IP(src=MY_IP, dst=SERVER_IP)/TCP(sport=TCP_SRC_PORT, dport=SERVER_PORT, seq=ack_num, ack=seq_num + 1, flags="A")/Raw(request)
                gtp_packet = make_gtp_packet(tcp_packet)
                tx_sock.sendto(bytes(gtp_packet), (GTP_DST_IP, 0))
                print(f"Sent TCP packet with seq num {seq_num + payload_len}, ack num {ack_num}")

            elif (tcp_state >= 2):
                if(tcp_state == 3):
                    break
                if(payload_len != 0):
                    tcp_packet = make_tcp_ack_packet(MY_IP, SERVER_IP, tcp_src_port, seq_num + payload_len, ack_num)
                    gtp_packet = make_gtp_packet(tcp_packet)
                    tx_sock.sendto(bytes(gtp_packet), (GTP_DST_IP, 0))
                    print(f"Sent TCP packet with seq num {seq_num + payload_len}, ack num {ack_num}")

            # Remove the processed packet information from the queue
            packet_info_queue.task_done()
    finally:
        print("Close Tx socket")
        tx_sock.close()  # Close the socket when the thread exits

# Create and start Rx Thread
receive_t = threading.Thread(target=receive_thread, args=(TCP_SRC_PORT,))
receive_t.start()

# Create and start Tx Thread
send_t = threading.Thread(target=send_thread, args=(TCP_SRC_PORT, packet_info_queue, sock, sseq))
send_t.start()

# Send a SYN packet encapsulated in GTP
tcp_packet, TCP_SRC_PORT = make_tcp_syn_packet(MY_IP, SERVER_IP, SERVER_PORT, TCP_SRC_PORT, sseq)
gtp_packet = make_gtp_packet(tcp_packet)
#print(gtp_packet.show())

sock.sendto(bytes(gtp_packet), (GTP_DST_IP, 0))
tcp_state = 1
print(f"sent SYN {TCP_SRC_PORT}")

# Wait for the receive thread to finish
receive_t.join()
send_t.join()

# Close the socket
sock.close()
