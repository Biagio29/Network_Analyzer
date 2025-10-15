def is_private_ip(ip, prefixes):
    """Verifica se IP è privato"""
    return any(ip.startswith(p) for p in prefixes)

def format_bytes(size_bytes):
    """Formatta dimensione file"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.1f} TB"
