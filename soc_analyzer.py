eventos = [
    {"ip": "192.168.0.10", "evento": "login_sucesso"},
    {"ip": "192.168.0.11", "evento": "login_falha"},
    {"ip": "192.168.0.11", "evento": "login_falha"},
    {"ip": "192.168.0.11", "evento": "login_falha"},
    {"ip": "10.0.0.5", "evento": "scan_porta"},
    {"ip": "10.0.0.5", "evento": "scan_porta"},
    {"ip": "172.16.0.7", "evento": "login_sucesso"},
    {"ip": "8.8.8.8", "evento": "acesso_externo"},
]

def contar_eventos(lista_eventos):
    contagem = {}
    for e in lista_eventos:
        tipo = e["evento"]
        contagem[tipo] = contagem.get(tipo, 0) + 1
    return contagem

def identificar_bruteforce(lista_eventos):
    falhas_por_ip = {}
    for e in lista_eventos:
        if e["evento"] == "login_falha":
            ip = e["ip"]
            falhas_por_ip[ip] = falhas_por_ip.get(ip, 0) + 1
    # critério simples: mais de 2 falhas
    suspeitos = [ip for ip, qtd in falhas_por_ip.items() if qtd > 2]
    return suspeitos

def identificar_scanners(lista_eventos):
    scans_por_ip = {}
    for e in lista_eventos:
        if e["evento"] == "scan_porta":
            ip = e["ip"]
            scans_por_ip[ip] = scans_por_ip.get(ip, 0) + 1
    # critério simples: mais de 1 scan
    suspeitos = [ip for ip, qtd in scans_por_ip.items() if qtd > 1]
    return suspeitos

def listar_ips_unicos(lista_eventos):
    return sorted(set(e["ip"] for e in lista_eventos))

def gerar_relatorio(lista_eventos):
    print("=== MINI SOC ANALYZER ===\n")
    print(f"Total de eventos analisados: {len(lista_eventos)}\n")
    print("Resumo por tipo:")
    resumo = contar_eventos(lista_eventos)
    for tipo, qtd in resumo.items():
        print(f"{tipo}: {qtd}")
    print("\nIPs únicos monitorados:")
    for ip in listar_ips_unicos(lista_eventos):
        print(ip)
    bruteforce = identificar_bruteforce(lista_eventos)
    if bruteforce:
        print("\nPossível brute force:")
        for ip in bruteforce:
            print(ip)
    scanners = identificar_scanners(lista_eventos)
    if scanners:
        print("\nPossível scanner:")
        for ip in scanners:
            print(ip)

if __name__ == "__main__":
    gerar_relatorio(eventos)
