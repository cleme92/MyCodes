
#!/usr/bin/env python3

import base64

def decode_dns_chunks():
    print("DNS Exfiltration Decoder")
    print("------------------------")
    print("Enter DNS query names one at a time.")
    print("Type 'done' when finished.\n")

    chunks = {}

    while True:
        query = input("DNS query: ").strip()

        if query.lower() == "done":
            break

        if not query:
            continue

        try:
            labels = query.split(".")

            # First label = encoded data
            # Second label = chunk number
            encoded_data = labels[0]
            chunk_number = int(labels[1])

            if chunk_number in chunks:
                print(f"Warning: Chunk {chunk_number} already exists.")

            chunks[chunk_number] = encoded_data

        except (IndexError, ValueError):
            print("Invalid query format. Expected: encodeddata.number.domain")

    if not chunks:
        print("No DNS chunks entered.")
        return

    try:
        # Reassemble chunks in sequence
        encoded_message = "".join(
            chunks[i] for i in sorted(chunks)
        )

        # Restore Base32 padding
        padding = "=" * ((8 - len(encoded_message) % 8) % 8)

        # Decode
        decoded_bytes = base64.b32decode(
            encoded_message.upper() + padding
        )

        decoded_message = decoded_bytes.decode("utf-8")

        print("\n------------------------")
        print("Encoded message:", encoded_message)
        print("Decoded message:", decoded_message)
        print("------------------------")

    except Exception as error:
        print("Decoding failed:", error)


if __name__ == "__main__":
    decode_dns_chunks()
