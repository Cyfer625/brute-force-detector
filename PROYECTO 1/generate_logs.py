#!/usr/bin/env python3
"""
Generador de Logs de Autenticación para Pruebas
Crea un archivo auth.log con eventos simulados incluyendo ataques de fuerza bruta
"""

from datetime import datetime, timedelta
import random

def generate_auth_logs(filename="auth.log", num_events=50):
    """
    Genera un archivo de logs con eventos de autenticación
    """
    
    # IPs normales (usuarios legítimos)
    normal_ips = [
        "192.168.1.100",
        "192.168.1.101",
        "10.0.0.50"
    ]
    
    # IPs atacantes (intentarán fuerza bruta)
    attacker_ips = [
        "203.0.113.45",   # Atacante 1
        "198.51.100.89",  # Atacante 2
    ]
    
    # Usuarios
    usernames = ["admin", "root", "user", "guest", "developer"]
    
    events = []
    current_time = datetime.now() - timedelta(minutes=10)
    
    # Generar eventos normales
    for i in range(num_events):
        ip = random.choice(normal_ips)
        username = random.choice(usernames)
        
        # 80% de éxito para usuarios normales
        if random.random() < 0.8:
            result = "SUCCESS"
        else:
            result = "FAILED"
        
        timestamp = current_time + timedelta(seconds=i*5)
        events.append(f"[{timestamp.strftime('%Y-%m-%d %H:%M:%S')}] {result} from {ip} user {username}")
    
    # Simular ataque de fuerza bruta del atacante 1
    print("Generando ataque de fuerza bruta desde 203.0.113.45...")
    attacker1_start = len(events)
    for i in range(8):  # 8 intentos fallidos rápidos
        timestamp = current_time + timedelta(seconds=(num_events + i) * 5)
        username = random.choice(["admin", "root"])
        events.append(f"[{timestamp.strftime('%Y-%m-%d %H:%M:%S')}] FAILED from {attacker_ips[0]} user {username}")
    
    # Más eventos normales
    for i in range(10):
        ip = random.choice(normal_ips)
        username = random.choice(usernames)
        result = "SUCCESS" if random.random() < 0.8 else "FAILED"
        timestamp = current_time + timedelta(seconds=(num_events + 8 + i) * 5)
        events.append(f"[{timestamp.strftime('%Y-%m-%d %H:%M:%S')}] {result} from {ip} user {username}")
    
    # Simular ataque de fuerza bruta del atacante 2
    print("Generando ataque de fuerza bruta desde 198.51.100.89...")
    for i in range(6):  # 6 intentos fallidos
        timestamp = current_time + timedelta(seconds=(num_events + 18 + i) * 5)
        username = "admin"
        events.append(f"[{timestamp.strftime('%Y-%m-%d %H:%M:%S')}] FAILED from {attacker_ips[1]} user {username}")
    
    # Escribir al archivo
    with open(filename, 'w') as f:
        for event in events:
            f.write(event + '\n')
    
    print(f"\n✓ Archivo {filename} generado exitosamente")
    print(f"✓ Total de eventos: {len(events)}")
    print(f"✓ Ataques simulados: 2 IPs distintas")
    print(f"\nAhora ejecuta: python brute_force_detector.py\n")


if __name__ == "__main__":
    print("="*60)
    print("GENERADOR DE LOGS DE AUTENTICACION")
    print("="*60)
    generate_auth_logs()
    print("\n" + "="*60)