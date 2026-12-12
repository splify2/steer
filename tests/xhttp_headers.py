import io


# Подмножество HPACK, которое пишет h2.c: статическая таблица и литералы без Huffman.
def headers(payload):
    src = io.BytesIO(payload)

    def integer(b, mask):
        n = b & mask
        if n == mask:
            shift = 0
            while True:
                c = src.read(1)[0]
                n += (c & 127) << shift
                if c < 128:
                    break
                shift += 7
        return n

    def string():
        b = src.read(1)[0]
        assert b < 128
        return src.read(integer(b, 127)).decode('ascii')

    names = {1: ':authority', 4: ':path', 17: 'accept-language', 19: 'accept',
             24: 'cache-control', 31: 'content-type', 51: 'referer', 58: 'user-agent'}
    fields = {}
    while b := src.read(1):
        b = b[0]
        if b & 128:
            key, value = {130: (':method', 'GET'), 131: (':method', 'POST'),
                          135: (':scheme', 'https')}[b]
        else:
            assert b < 16
            k = integer(b, 15)
            key, value = names[k] if k else string(), string()
        assert key not in fields
        fields[key] = value
    return fields
