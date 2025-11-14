#!/usr/bin/env python3
"""
Detector de Ataques de Fuerza Bruta
Monitorea logs de autenticación y detecta patrones sospechosos
"""

import re
import time
from datetime import datetime
from collections import defaultdict
from colorama import init, Fore, Style

# Inicializar colorama para colores en consola
init(autoreset=True)

class BruteForceDetector:
    def __init__(self, max_attempts=5, time_window=60, block_duration=300):
        """
        Inicializa el detector
        
        Args:
            max_attempts: Número máximo de intentos fallidos permitidos
            time_window: Ventana de tiempo en segundos para contar intentos
            block_duration: Duración del bloqueo en segundos
        """
        self.max_attempts = max_attempts
        self.time_window = time_window
        self.block_duration = block_duration
        
        # Diccionarios para rastrear intentos y bloqueos
        self.failed_attempts = defaultdict(list)
        self.blocked_ips = {}
        
        print(f"{Fore.GREEN}[✓] Detector de Fuerza Bruta Iniciado")
        print(f"{Fore.CYAN}[i] Configuración:")
        print(f"    - Máximo de intentos: {max_attempts}")
        print(f"    - Ventana de tiempo: {time_window}s")
        print(f"    - Duración de bloqueo: {block_duration}s\n")
    
    def parse_log_line(self, line):
        """
        Parsea una línea de log y extrae información relevante
        
        Formato esperado: [TIMESTAMP] RESULT from IP_ADDRESS user USERNAME
        """
        pattern = r'\[(.*?)\]\s+(SUCCESS|FAILED)\s+from\s+([\d.]+)\s+user\s+(\w+)'
        match = re.search(pattern, line)
        
        if match:
            timestamp_str, result, ip, username = match.groups()
            timestamp = datetime.strptime(timestamp_str, '%Y-%m-%d %H:%M:%S')
            return {
                'timestamp': timestamp,
                'result': result,
                'ip': ip,
                'username': username
            }
        return None
    
    def check_brute_force(self, ip, timestamp):
        """
        Verifica si una IP está realizando un ataque de fuerza bruta
        """
        current_time = timestamp.timestamp()
        
        # Limpiar intentos antiguos fuera de la ventana de tiempo
        self.failed_attempts[ip] = [
            t for t in self.failed_attempts[ip] 
            if current_time - t < self.time_window
        ]
        
        # Agregar el intento actual
        self.failed_attempts[ip].append(current_time)
        
        # Verificar si excede el límite
        if len(self.failed_attempts[ip]) >= self.max_attempts:
            return True
        return False
    
    def block_ip(self, ip, timestamp):
        """
        Bloquea una IP sospechosa
        """
        self.blocked_ips[ip] = timestamp.timestamp() + self.block_duration
        print(f"{Fore.RED}[!] ALERTA: IP {ip} BLOQUEADA por ataque de fuerza bruta")
        print(f"{Fore.YELLOW}[!] Intentos detectados: {len(self.failed_attempts[ip])}")
        print(f"{Fore.YELLOW}[!] Duración del bloqueo: {self.block_duration}s\n")
    
    def is_blocked(self, ip, current_time):
        """
        Verifica si una IP está actualmente bloqueada
        """
        if ip in self.blocked_ips:
            if current_time < self.blocked_ips[ip]:
                return True
            else:
                # El bloqueo expiró
                del self.blocked_ips[ip]
                print(f"{Fore.GREEN}[✓] Bloqueo expirado para IP {ip}\n")
        return False
    
    def process_log_line(self, line):
        """
        Procesa una línea de log y toma acciones si es necesario
        """
        log_entry = self.parse_log_line(line)
        
        if not log_entry:
            return
        
        ip = log_entry['ip']
        timestamp = log_entry['timestamp']
        result = log_entry['result']
        username = log_entry['username']
        
        current_time = timestamp.timestamp()
        
        # Verificar si la IP ya está bloqueada
        if self.is_blocked(ip, current_time):
            print(f"{Fore.RED}[X] Intento de {ip} RECHAZADO (IP bloqueada)")
            return
        
        if result == 'FAILED':
            print(f"{Fore.YELLOW}[!] Intento fallido: {ip} (usuario: {username})")
            
            # Verificar si es un ataque de fuerza bruta
            if self.check_brute_force(ip, timestamp):
                self.block_ip(ip, timestamp)
        else:
            print(f"{Fore.GREEN}[✓] Login exitoso: {ip} (usuario: {username})")
    
    def monitor_log_file(self, log_file):
        """
        Monitorea un archivo de log en tiempo real
        """
        print(f"{Fore.CYAN}[i] Monitoreando archivo: {log_file}\n")
        
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                # Procesar líneas existentes
                line_count = 0
                for line in f:
                    line = line.strip()
                    if line:
                        self.process_log_line(line)
                        line_count += 1
                        time.sleep(0.05)  # Simular tiempo real
                
                print(f"\n{Fore.CYAN}[i] Procesadas {line_count} líneas del log")
                print(f"{Fore.CYAN}[i] Análisis completado\n")
                
        except FileNotFoundError:
            print(f"{Fore.RED}[X] Error: Archivo {log_file} no encontrado")
            print(f"{Fore.YELLOW}[!] Asegúrate de ejecutar primero: python generate_logs.py")
        except KeyboardInterrupt:
            print(f"\n{Fore.YELLOW}[!] Detector detenido por el usuario")
    
    def generate_report(self):
        """
        Genera un reporte de las IPs bloqueadas
        """
        print(f"\n{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}REPORTE DE SEGURIDAD")
        print(f"{Fore.CYAN}{'='*60}")
        print(f"\n{Fore.YELLOW}IPs actualmente bloqueadas: {len(self.blocked_ips)}")
        
        if self.blocked_ips:
            for ip, expiry_time in self.blocked_ips.items():
                remaining = int(expiry_time - time.time())
                if remaining > 0:
                    print(f"  - {ip}: {remaining}s restantes")
        else:
            print(f"  {Fore.GREEN}No hay IPs bloqueadas actualmente")
        
        print(f"\n{Fore.YELLOW}IPs con intentos fallidos registrados: {len(self.failed_attempts)}")
        for ip, attempts in self.failed_attempts.items():
            print(f"  - {ip}: {len(attempts)} intentos")
        
        print(f"\n{Fore.CYAN}{'='*60}\n")


if __name__ == "__main__":
    # Crear instancia del detector
    detector = BruteForceDetector(
        max_attempts=5,      # 5 intentos fallidos
        time_window=60,      # en 60 segundos
        block_duration=300   # bloquear por 5 minutos
    )
    
    # Monitorear archivo de logs
    log_file = "auth.log"
    detector.monitor_log_file(log_file)
    
    # Generar reporte final
    detector.generate_report()