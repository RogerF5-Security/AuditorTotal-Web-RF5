#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AuditorTotal-Web-RF5.py - Ultimate Pentest Web Swiss Army Knife
Author: RogerF5
Python Version: 3.x

A comprehensive web security auditing tool with a modern GUI interface.
Performs extensive reconnaissance, vulnerability testing, and security analysis.
"""

import sys
import os
import re
import socket
import ssl
import json
import threading
import time
from datetime import datetime
from urllib.parse import urlparse, urljoin, parse_qs
from collections import defaultdict
import subprocess

# Standard library imports
import requests
from requests.exceptions import RequestException, Timeout, ConnectionError
from bs4 import BeautifulSoup
import dns.resolver
import whois

# GUI Framework - Using tkinter for maximum compatibility
import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
from tkinter.ttk import Progressbar, Notebook

# Disable SSL warnings for testing purposes
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ============================================================================
# CONSTANTS & CONFIGURATION
# ============================================================================

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
TIMEOUT = 10
MAX_THREADS = 5

# Common paths to enumerate
COMMON_PATHS = [
    '/admin', '/administrator', '/admin.php', '/admin/', '/login', '/login.php',
    '/wp-admin', '/wp-login.php', '/phpmyadmin', '/phpMyAdmin',
    '/api', '/api/', '/v1', '/v2', '/test', '/testing', '/dev', '/development',
    '/backup', '/backups', '/old', '/.git', '/.git/config', '/.env',
    '/config', '/configuration', '/conf', '/config.php', '/config.json',
    '/robots.txt', '/sitemap.xml', '/sitemap_index.xml',
    '/.well-known/', '/README', '/README.md', '/LICENSE',
    '/server-status', '/server-info', '/.htaccess', '/web.config',
    '/crossdomain.xml', '/clientaccesspolicy.xml',
    '/swagger', '/swagger-ui', '/swagger.json', '/api-docs',
    '/graphql', '/graphiql', '/console', '/debug'
]

# Common subdomains for discovery
COMMON_SUBDOMAINS = [
    'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
    'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'mobile', 'm', 'dev',
    'test', 'staging', 'api', 'admin', 'blog', 'shop', 'store', 'portal'
]

# XSS payloads for testing
XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "<svg/onload=alert('XSS')>",
    "javascript:alert('XSS')",
    "'><script>alert(String.fromCharCode(88,83,83))</script>",
    "<iframe src=javascript:alert('XSS')>",
]

# SQL Injection payloads
SQLI_PAYLOADS = [
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR '1'='1' #",
    "' OR '1'='1'/*",
    "admin' --",
    "admin' #",
    "' UNION SELECT NULL--",
    "' AND 1=1--",
    "' AND 1=2--",
    "1' AND SLEEP(5)--",
]

# Common credentials for brute force
COMMON_CREDENTIALS = [
    ('admin', 'admin'), ('admin', 'password'), ('admin', '123456'),
    ('root', 'root'), ('root', 'toor'), ('root', 'password'),
    ('administrator', 'administrator'), ('user', 'user'),
    ('test', 'test'), ('guest', 'guest')
]

# Top 100 most common ports
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1723, 3306, 3389, 5900, 8080, 8443, 8888, 9090, 9999, 10000,
    20, 69, 88, 389, 464, 636, 873, 1433, 1521, 2049, 2082, 2083, 2086,
    2087, 2095, 2096, 3128, 5432, 5800, 5901, 6379, 6667, 7001, 8000,
    8008, 8081, 8082, 8089, 8181, 8291, 8333, 8834, 9000, 9001, 9080,
    9200, 9418, 10050, 27017, 50000, 50070, 5555, 5556, 5984, 6000,
    7777, 8181, 9100, 9300, 11211, 15672, 27018, 50000, 8009, 8161,
    9091, 9092, 9093, 61616, 8500, 2181, 9092, 7077, 4848, 8085
]


# ============================================================================
# AUDIT ENGINE - CORE SECURITY TESTING MODULES
# ============================================================================

class WebAuditor:
    """Main auditing engine that performs all security tests"""
    
    def __init__(self, target_url, progress_callback=None, log_callback=None):
        """
        Initialize the Web Auditor
        
        Args:
            target_url: The URL to audit
            progress_callback: Function to update progress (0-100)
            log_callback: Function to log messages
        """
        self.target_url = target_url if target_url.startswith('http') else f'http://{target_url}'
        self.parsed_url = urlparse(self.target_url)
        self.domain = self.parsed_url.netloc
        self.base_url = f"{self.parsed_url.scheme}://{self.parsed_url.netloc}"
        
        self.progress_callback = progress_callback or (lambda x: None)
        self.log_callback = log_callback or (lambda x: None)
        
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': USER_AGENT})
        self.session.verify = False
        
        # Results storage
        self.results = {
            'target': self.target_url,
            'scan_time': datetime.now().isoformat(),
            'reconnaissance': {},
            'security_headers': {},
            'vulnerabilities': {},
            'ports': {},
            'risk_score': 0
        }
        
    def log(self, message):
        """Log a message"""
        self.log_callback(f"[{datetime.now().strftime('%H:%M:%S')}] {message}")
        
    def update_progress(self, value):
        """Update progress bar"""
        self.progress_callback(value)
        
    def run_full_audit(self):
        """Execute complete security audit"""
        try:
            self.log(f"🎯 Iniciando auditoría completa de: {self.target_url}")
            
            # Module 1: Reconnaissance (0-30%)
            self.log("📡 Módulo 1: Reconocimiento y OSINT...")
            self.update_progress(5)
            self.reconnaissance()
            self.update_progress(30)
            
            # Module 2: Configuration & Defense Analysis (30-60%)
            self.log("🛡️ Módulo 2: Análisis de configuración y defensas...")
            self.security_analysis()
            self.update_progress(60)
            
            # Module 3: Active Vulnerability Testing (60-90%)
            self.log("🔥 Módulo 3: Pruebas activas de vulnerabilidades...")
            self.vulnerability_testing()
            self.update_progress(90)
            
            # Calculate risk score
            self.calculate_risk_score()
            self.update_progress(100)
            
            self.log("✅ Auditoría completada exitosamente")
            return self.results
            
        except Exception as e:
            self.log(f"❌ Error durante la auditoría: {str(e)}")
            return None
    
    # ========================================================================
    # MODULE 1: RECONNAISSANCE & OSINT
    # ========================================================================
    
    def reconnaissance(self):
        """Perform reconnaissance and OSINT gathering"""
        self.results['reconnaissance'] = {
            'subdomains': self.discover_subdomains(),
            'whois': self.get_whois_info(),
            'common_files': self.enumerate_common_files(),
            'technology': self.fingerprint_technology()
        }
        
    def discover_subdomains(self):
        """Passive subdomain discovery using DNS queries"""
        self.log("🔍 Descubriendo subdominios...")
        found_subdomains = []
        
        # Extract base domain (handle www.)
        base_domain = self.domain.replace('www.', '')
        
        for subdomain in COMMON_SUBDOMAINS:
            try:
                full_domain = f"{subdomain}.{base_domain}"
                answers = dns.resolver.resolve(full_domain, 'A')
                ips = [str(rdata) for rdata in answers]
                found_subdomains.append({
                    'subdomain': full_domain,
                    'ips': ips
                })
                self.log(f"  ✓ Encontrado: {full_domain} -> {', '.join(ips)}")
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout, Exception):
                pass
                
        self.log(f"📊 Total de subdominios encontrados: {len(found_subdomains)}")
        return found_subdomains
    
    def get_whois_info(self):
        """Retrieve WHOIS information for the domain"""
        self.log("📋 Consultando información WHOIS...")
        try:
            base_domain = self.domain.replace('www.', '')
            w = whois.whois(base_domain)
            
            whois_data = {
                'registrar': str(w.registrar) if w.registrar else 'N/A',
                'creation_date': str(w.creation_date) if w.creation_date else 'N/A',
                'expiration_date': str(w.expiration_date) if w.expiration_date else 'N/A',
                'name_servers': w.name_servers if w.name_servers else []
            }
            
            self.log(f"  ✓ Registrador: {whois_data['registrar']}")
            return whois_data
        except Exception as e:
            self.log(f"  ⚠️ No se pudo obtener WHOIS: {str(e)}")
            return {'error': str(e)}
    
    def enumerate_common_files(self):
        """Enumerate common and sensitive files/directories"""
        self.log("📂 Enumerando archivos y directorios comunes...")
        found_paths = []
        
        for path in COMMON_PATHS:
            try:
                url = urljoin(self.base_url, path)
                response = self.session.get(url, timeout=TIMEOUT, allow_redirects=False)
                
                if response.status_code in [200, 301, 302, 401, 403]:
                    found_paths.append({
                        'path': path,
                        'status': response.status_code,
                        'size': len(response.content),
                        'url': url
                    })
                    self.log(f"  ✓ [{response.status_code}] {path}")
                    
            except Exception:
                pass
                
        self.log(f"📊 Rutas encontradas: {len(found_paths)}")
        return found_paths
    
    def fingerprint_technology(self):
        """Deep technology fingerprinting"""
        self.log("🔬 Identificando tecnologías...")
        tech_info = {
            'server': 'Unknown',
            'cms': [],
            'frameworks': [],
            'languages': [],
            'libraries': []
        }
        
        try:
            response = self.session.get(self.target_url, timeout=TIMEOUT)
            headers = response.headers
            content = response.text.lower()
            
            # Server identification
            tech_info['server'] = headers.get('Server', 'Unknown')
            tech_info['powered_by'] = headers.get('X-Powered-By', 'Unknown')
            
            # CMS Detection
            cms_signatures = {
                'WordPress': ['wp-content', 'wp-includes', 'wp-json'],
                'Joomla': ['joomla', '/components/', '/modules/'],
                'Drupal': ['drupal', '/sites/default/', '/sites/all/'],
                'Magento': ['magento', 'mage/cookies.js'],
                'PrestaShop': ['prestashop', 'presta'],
                'Shopify': ['shopify', 'cdn.shopify.com']
            }
            
            for cms, signatures in cms_signatures.items():
                if any(sig in content for sig in signatures):
                    tech_info['cms'].append(cms)
                    
            # Framework Detection
            framework_signatures = {
                'Laravel': ['laravel', 'laravel_session'],
                'Django': ['django', 'csrftoken', 'djdt'],
                'Ruby on Rails': ['rails', 'csrf-token', '_csrf_token'],
                'Express.js': ['express', 'x-powered-by: express'],
                'Spring': ['spring', 'jsessionid'],
                'ASP.NET': ['asp.net', '__viewstate', 'aspxauth']
            }
            
            for framework, signatures in framework_signatures.items():
                if any(sig in content for sig in signatures):
                    tech_info['frameworks'].append(framework)
                    
            # JavaScript Libraries
            js_libraries = {
                'jQuery': 'jquery',
                'React': 'react',
                'Angular': 'angular',
                'Vue.js': 'vue',
                'Bootstrap': 'bootstrap'
            }
            
            for lib, signature in js_libraries.items():
                if signature in content:
                    tech_info['libraries'].append(lib)
                    
            self.log(f"  ✓ Servidor: {tech_info['server']}")
            if tech_info['cms']:
                self.log(f"  ✓ CMS detectado: {', '.join(tech_info['cms'])}")
                
        except Exception as e:
            self.log(f"  ⚠️ Error en fingerprinting: {str(e)}")
            
        return tech_info
    
    # ========================================================================
    # MODULE 2: CONFIGURATION & DEFENSE ANALYSIS
    # ========================================================================
    
    def security_analysis(self):
        """Analyze security configuration and defenses"""
        self.results['security_headers'] = {
            'headers': self.analyze_security_headers(),
            'cookies': self.analyze_cookies(),
            'waf': self.detect_waf(),
            'error_disclosure': self.test_error_disclosure(),
            'ssl': self.analyze_ssl()
        }
        
        # Port scanning
        self.results['ports'] = self.scan_common_ports()
        
    def analyze_security_headers(self):
        """Comprehensive HTTP security headers analysis"""
        self.log("🔐 Analizando cabeceras de seguridad HTTP...")
        header_analysis = {}
        
        try:
            response = self.session.get(self.target_url, timeout=TIMEOUT)
            headers = response.headers
            
            # Check critical security headers
            security_headers = {
                'Content-Security-Policy': 'Missing',
                'Strict-Transport-Security': 'Missing',
                'X-Frame-Options': 'Missing',
                'X-Content-Type-Options': 'Missing',
                'X-XSS-Protection': 'Missing',
                'Referrer-Policy': 'Missing',
                'Permissions-Policy': 'Missing'
            }
            
            for header in security_headers.keys():
                if header in headers:
                    security_headers[header] = headers[header]
                    self.log(f"  ✓ {header}: Presente")
                else:
                    self.log(f"  ⚠️ {header}: Ausente")
                    
            header_analysis = security_headers
            
        except Exception as e:
            self.log(f"  ❌ Error analizando headers: {str(e)}")
            
        return header_analysis
    
    def analyze_cookies(self):
        """Analyze cookie security attributes"""
        self.log("🍪 Analizando configuración de cookies...")
        cookie_analysis = []
        
        try:
            response = self.session.get(self.target_url, timeout=TIMEOUT)
            cookies = response.cookies
            
            for cookie in cookies:
                analysis = {
                    'name': cookie.name,
                    'secure': cookie.secure,
                    'httponly': bool(cookie._rest.get('HttpOnly')),
                    'samesite': cookie._rest.get('SameSite', 'Not Set'),
                    'domain': cookie.domain,
                    'path': cookie.path
                }
                cookie_analysis.append(analysis)
                
                flags = []
                if not analysis['secure']:
                    flags.append('⚠️ Sin Secure')
                if not analysis['httponly']:
                    flags.append('⚠️ Sin HttpOnly')
                if analysis['samesite'] == 'Not Set':
                    flags.append('⚠️ Sin SameSite')
                    
                status = ' '.join(flags) if flags else '✓ Segura'
                self.log(f"  {cookie.name}: {status}")
                
        except Exception as e:
            self.log(f"  ⚠️ Error analizando cookies: {str(e)}")
            
        return cookie_analysis
    
    def detect_waf(self):
        """Detect Web Application Firewall presence"""
        self.log("🛡️ Detectando presencia de WAF/CDN...")
        waf_detected = {
            'detected': False,
            'type': 'Unknown',
            'indicators': []
        }
        
        try:
            # Test with suspicious payload
            test_url = f"{self.target_url}?test=<script>alert('xss')</script>"
            response = self.session.get(test_url, timeout=TIMEOUT)
            
            # WAF signatures in headers and content
            waf_signatures = {
                'Cloudflare': ['cloudflare', 'cf-ray'],
                'AWS WAF': ['x-amzn-requestid', 'x-amz-cf-id'],
                'Akamai': ['akamai', 'ak-'],
                'Incapsula': ['incapsula', 'x-iinfo'],
                'Sucuri': ['sucuri', 'x-sucuri-id'],
                'ModSecurity': ['modsecurity', 'mod_security'],
                'F5 BIG-IP': ['bigip', 'f5'],
                'Barracuda': ['barracuda'],
                'Fortinet': ['fortigate', 'fortiweb']
            }
            
            headers_str = str(response.headers).lower()
            content = response.text.lower()
            
            for waf_name, signatures in waf_signatures.items():
                for signature in signatures:
                    if signature in headers_str or signature in content:
                        waf_detected['detected'] = True
                        waf_detected['type'] = waf_name
                        waf_detected['indicators'].append(signature)
                        
            if waf_detected['detected']:
                self.log(f"  ⚠️ WAF detectado: {waf_detected['type']}")
            else:
                self.log("  ℹ️ No se detectó WAF")
                
        except Exception as e:
            self.log(f"  ⚠️ Error en detección de WAF: {str(e)}")
            
        return waf_detected
    
    def test_error_disclosure(self):
        """Test for verbose error messages and information disclosure"""
        self.log("🐛 Probando divulgación de errores...")
        error_tests = []
        
        test_cases = [
            ('nonexistent.php', 'PHP Error'),
            ('test.asp', 'ASP Error'),
            ("'", 'SQL Error'),
            ('../../../etc/passwd', 'Path Traversal'),
        ]
        
        try:
            for test_path, test_type in test_cases:
                url = urljoin(self.base_url, test_path)
                response = self.session.get(url, timeout=TIMEOUT)
                
                # Look for error signatures
                error_signatures = [
                    'stack trace', 'traceback', 'exception', 'fatal error',
                    'warning:', 'notice:', 'mysql', 'postgresql', 'oracle',
                    'sql syntax', 'odbc', 'jdbc', 'internal server error',
                    'debug', 'line ', 'file /'
                ]
                
                content_lower = response.text.lower()
                found_errors = [sig for sig in error_signatures if sig in content_lower]
                
                if found_errors:
                    error_tests.append({
                        'test': test_type,
                        'url': url,
                        'status': response.status_code,
                        'errors_found': found_errors
                    })
                    self.log(f"  ⚠️ {test_type}: Posible divulgación de información")
                    
        except Exception as e:
            self.log(f"  ⚠️ Error en prueba de divulgación: {str(e)}")
            
        return error_tests
    
    def analyze_ssl(self):
        """Analyze SSL/TLS configuration"""
        self.log("🔒 Analizando configuración SSL/TLS...")
        ssl_info = {
            'enabled': False,
            'version': 'Unknown',
            'certificate': {}
        }
        
        if self.parsed_url.scheme != 'https':
            self.log("  ⚠️ HTTPS no habilitado")
            return ssl_info
            
        try:
            hostname = self.domain
            port = 443
            
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((hostname, port), timeout=TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    ssl_info['enabled'] = True
                    ssl_info['version'] = ssock.version()
                    cert = ssock.getpeercert()
                    
                    if cert:
                        ssl_info['certificate'] = {
                            'subject': dict(x[0] for x in cert.get('subject', [])),
                            'issuer': dict(x[0] for x in cert.get('issuer', [])),
                            'version': cert.get('version'),
                            'notBefore': cert.get('notBefore'),
                            'notAfter': cert.get('notAfter')
                        }
                        
            self.log(f"  ✓ SSL/TLS habilitado: {ssl_info['version']}")
            
        except Exception as e:
            self.log(f"  ⚠️ Error analizando SSL: {str(e)}")
            
        return ssl_info
    
    def scan_common_ports(self):
        """Non-intrusive scan of common ports"""
        self.log("🔌 Escaneando puertos comunes...")
        open_ports = []
        
        try:
            hostname = self.domain
            # Scan top 20 ports for speed
            ports_to_scan = COMMON_PORTS[:20]
            
            for port in ports_to_scan:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    result = sock.connect_ex((hostname, port))
                    sock.close()
                    
                    if result == 0:
                        open_ports.append(port)
                        self.log(f"  ✓ Puerto {port}: ABIERTO")
                except Exception:
                    pass
                    
        except Exception as e:
            self.log(f"  ⚠️ Error en escaneo de puertos: {str(e)}")
            
        self.log(f"📊 Puertos abiertos encontrados: {len(open_ports)}")
        return open_ports
    
    # ========================================================================
    # MODULE 3: ACTIVE VULNERABILITY TESTING
    # ========================================================================
    
    def vulnerability_testing(self):
        """Execute active vulnerability tests"""
        self.results['vulnerabilities'] = {
            'xss': self.test_xss(),
            'sqli': self.test_sql_injection(),
            'auth': self.test_authentication()
        }
        
    def test_xss(self):
        """Test for Cross-Site Scripting vulnerabilities"""
        self.log("💉 Probando vulnerabilidades XSS...")
        xss_findings = []
        
        try:
            # Find forms and input fields
            response = self.session.get(self.target_url, timeout=TIMEOUT)
            soup = BeautifulSoup(response.content, 'html.parser')
            
            forms = soup.find_all('form')
            self.log(f"  🔍 Encontrados {len(forms)} formularios")
            
            for idx, form in enumerate(forms[:3]):  # Test first 3 forms
                action = form.get('action', '')
                method = form.get('method', 'get').lower()
                form_url = urljoin(self.target_url, action)
                
                inputs = form.find_all(['input', 'textarea'])
                
                for payload in XSS_PAYLOADS[:3]:  # Test with 3 payloads
                    form_data = {}
                    for input_tag in inputs:
                        input_name = input_tag.get('name')
                        input_type = input_tag.get('type', 'text')
                        
                        if input_name:
                            if input_type in ['text', 'search', 'email']:
                                form_data[input_name] = payload
                            else:
                                form_data[input_name] = 'test'
                    
                    try:
                        if method == 'post':
                            test_response = self.session.post(form_url, data=form_data, timeout=TIMEOUT)
                        else:
                            test_response = self.session.get(form_url, params=form_data, timeout=TIMEOUT)
                        
                        # Check if payload is reflected unescaped
                        if payload in test_response.text:
                            xss_findings.append({
                                'type': 'Reflected XSS',
                                'url': form_url,
                                'method': method.upper(),
                                'payload': payload,
                                'vulnerable': True
                            })
                            self.log(f"  🚨 XSS detectado en formulario {idx + 1}")
                            break
                            
                    except Exception:
                        pass
                        
            # Test URL parameters
            parsed = urlparse(self.target_url)
            if parsed.query:
                params = parse_qs(parsed.query)
                for param in list(params.keys())[:2]:  # Test 2 parameters
                    for payload in XSS_PAYLOADS[:2]:
                        test_params = params.copy()
                        test_params[param] = payload
                        
                        try:
                            test_url = f"{self.base_url}{parsed.path}"
                            test_response = self.session.get(test_url, params=test_params, timeout=TIMEOUT)
                            
                            if payload in test_response.text:
                                xss_findings.append({
                                    'type': 'Reflected XSS',
                                    'url': test_url,
                                    'parameter': param,
                                    'payload': payload,
                                    'vulnerable': True
                                })
                                self.log(f"  🚨 XSS detectado en parámetro: {param}")
                                
                        except Exception:
                            pass
                            
            if not xss_findings:
                self.log("  ✓ No se detectaron vulnerabilidades XSS evidentes")
                
        except Exception as e:
            self.log(f"  ⚠️ Error en prueba XSS: {str(e)}")
            
        return xss_findings
    
    def test_sql_injection(self):
        """Test for SQL Injection vulnerabilities"""
        self.log("💉 Probando inyección SQL...")
        sqli_findings = []
        
        try:
            # Test URL parameters
            parsed = urlparse(self.target_url)
            if parsed.query:
                params = parse_qs(parsed.query)
                
                for param in list(params.keys())[:2]:  # Test 2 parameters
                    for payload in SQLI_PAYLOADS[:3]:  # Test 3 payloads
                        test_params = params.copy()
                        test_params[param] = payload
                        
                        try:
                            test_url = f"{self.base_url}{parsed.path}"
                            test_response = self.session.get(test_url, params=test_params, timeout=TIMEOUT)
                            
                            # SQL error signatures
                            sql_errors = [
                                'sql syntax', 'mysql', 'postgresql', 'oracle', 'sqlite',
                                'odbc', 'jdbc', 'warning: mysql', 'unclosed quotation',
                                'syntax error', 'database error', 'sqlexception'
                            ]
                            
                            content_lower = test_response.text.lower()
                            if any(error in content_lower for error in sql_errors):
                                sqli_findings.append({
                                    'type': 'SQL Injection',
                                    'url': test_url,
                                    'parameter': param,
                                    'payload': payload,
                                    'vulnerable': True,
                                    'evidence': 'SQL error in response'
                                })
                                self.log(f"  🚨 SQLi detectado en parámetro: {param}")
                                break
                                
                        except Exception:
                            pass
                            
            if not sqli_findings:
                self.log("  ✓ No se detectaron vulnerabilidades SQLi evidentes")
                
        except Exception as e:
            self.log(f"  ⚠️ Error en prueba SQLi: {str(e)}")
            
        return sqli_findings
    
    def test_authentication(self):
        """Light brute force on detected login pages"""
        self.log("🔑 Probando credenciales por defecto...")
        auth_findings = []
        
        try:
            # Look for login forms
            response = self.session.get(self.target_url, timeout=TIMEOUT)
            soup = BeautifulSoup(response.content, 'html.parser')
            
            forms = soup.find_all('form')
            login_forms = []
            
            for form in forms:
                form_text = str(form).lower()
                if any(keyword in form_text for keyword in ['login', 'signin', 'password', 'username']):
                    login_forms.append(form)
                    
            self.log(f"  🔍 Encontrados {len(login_forms)} formularios de login")
            
            for form in login_forms[:1]:  # Test only first login form
                action = form.get('action', '')
                method = form.get('method', 'post').lower()
                form_url = urljoin(self.target_url, action)
                
                # Identify username and password fields
                inputs = form.find_all('input')
                username_field = None
                password_field = None
                
                for input_tag in inputs:
                    input_type = input_tag.get('type', '').lower()
                    input_name = input_tag.get('name', '').lower()
                    
                    if input_type == 'password' or 'password' in input_name or 'pass' in input_name:
                        password_field = input_tag.get('name')
                    elif input_type in ['text', 'email'] or 'user' in input_name or 'email' in input_name:
                        username_field = input_tag.get('name')
                        
                if username_field and password_field:
                    # Try common credentials (limited to 3 attempts)
                    for username, password in COMMON_CREDENTIALS[:3]:
                        form_data = {
                            username_field: username,
                            password_field: password
                        }
                        
                        try:
                            if method == 'post':
                                test_response = self.session.post(form_url, data=form_data, timeout=TIMEOUT, allow_redirects=False)
                            else:
                                test_response = self.session.get(form_url, params=form_data, timeout=TIMEOUT, allow_redirects=False)
                            
                            # Check for successful login indicators
                            success_indicators = [
                                test_response.status_code in [200, 302, 301],
                                'welcome' in test_response.text.lower(),
                                'dashboard' in test_response.text.lower(),
                                'logout' in test_response.text.lower()
                            ]
                            
                            if any(success_indicators) and 'error' not in test_response.text.lower():
                                auth_findings.append({
                                    'type': 'Weak Credentials',
                                    'url': form_url,
                                    'username': username,
                                    'status': 'Potentially vulnerable',
                                    'status_code': test_response.status_code
                                })
                                self.log(f"  🚨 Credenciales débiles detectadas: {username}")
                                
                        except Exception:
                            pass
                            
            if not auth_findings:
                self.log("  ✓ No se encontraron credenciales débiles")
                
        except Exception as e:
            self.log(f"  ⚠️ Error en prueba de autenticación: {str(e)}")
            
        return auth_findings
    
    def calculate_risk_score(self):
        """Calculate overall risk score based on findings"""
        score = 0
        
        # Missing security headers (5 points each)
        headers = self.results['security_headers']['headers']
        for header, value in headers.items():
            if value == 'Missing':
                score += 5
                
        # Insecure cookies (3 points each)
        cookies = self.results['security_headers']['cookies']
        for cookie in cookies:
            if not cookie['secure']:
                score += 3
            if not cookie['httponly']:
                score += 3
                
        # Vulnerabilities (20 points each)
        vuln = self.results['vulnerabilities']
        score += len(vuln.get('xss', [])) * 20
        score += len(vuln.get('sqli', [])) * 20
        score += len(vuln.get('auth', [])) * 15
        
        # Error disclosure (10 points each)
        errors = self.results['security_headers'].get('error_disclosure', [])
        score += len(errors) * 10
        
        # Open ports (2 points each)
        ports = self.results.get('ports', [])
        score += len(ports) * 2
        
        self.results['risk_score'] = min(score, 100)
        self.log(f"📊 Puntuación de riesgo: {self.results['risk_score']}/100")


# ============================================================================
# REPORT GENERATOR - SPANISH NARRATIVE REPORTS
# ============================================================================

class ReportGenerator:
    """Generate comprehensive Spanish-language security reports"""
    
    def __init__(self, audit_results):
        self.results = audit_results
        
    def generate_html_report(self, output_path):
        """Generate detailed HTML report in Spanish"""
        
        html = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Informe de Auditoría de Seguridad Web - {self.results['target']}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        .header h1 {{
            margin: 0;
            font-size: 2.5em;
        }}
        .header .subtitle {{
            opacity: 0.9;
            margin-top: 10px;
        }}
        .section {{
            background: white;
            padding: 25px;
            margin-bottom: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .section h2 {{
            color: #667eea;
            border-bottom: 3px solid #667eea;
            padding-bottom: 10px;
            margin-top: 0;
        }}
        .risk-score {{
            font-size: 3em;
            font-weight: bold;
            text-align: center;
            padding: 20px;
            border-radius: 50%;
            width: 150px;
            height: 150px;
            line-height: 150px;
            margin: 20px auto;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        .risk-low {{ background-color: #4caf50; color: white; }}
        .risk-medium {{ background-color: #ff9800; color: white; }}
        .risk-high {{ background-color: #f44336; color: white; }}
        .finding {{
            background-color: #f9f9f9;
            border-left: 4px solid #667eea;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }}
        .finding.critical {{
            border-left-color: #f44336;
            background-color: #ffebee;
        }}
        .finding.high {{
            border-left-color: #ff9800;
            background-color: #fff3e0;
        }}
        .finding.medium {{
            border-left-color: #2196f3;
            background-color: #e3f2fd;
        }}
        .finding h3 {{
            margin-top: 0;
            color: #333;
        }}
        .recommendation {{
            background-color: #e8f5e9;
            border-left: 4px solid #4caf50;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background-color: #667eea;
            color: white;
        }}
        tr:hover {{
            background-color: #f5f5f5;
        }}
        .badge {{
            display: inline-block;
            padding: 5px 10px;
            border-radius: 3px;
            font-size: 0.85em;
            font-weight: bold;
            margin: 2px;
        }}
        .badge-success {{ background-color: #4caf50; color: white; }}
        .badge-warning {{ background-color: #ff9800; color: white; }}
        .badge-danger {{ background-color: #f44336; color: white; }}
        .badge-info {{ background-color: #2196f3; color: white; }}
        .footer {{
            text-align: center;
            margin-top: 40px;
            padding: 20px;
            color: #666;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ AuditorTotal-Web</h1>
        <div class="subtitle">Informe Completo de Auditoría de Seguridad Web</div>
        <div class="subtitle">Objetivo: {self.results['target']}</div>
        <div class="subtitle">Fecha: {self.results['scan_time']}</div>
    </div>
"""
        
        # Risk Score Section
        risk_score = self.results.get('risk_score', 0)
        risk_class = 'risk-low' if risk_score < 30 else ('risk-medium' if risk_score < 60 else 'risk-high')
        risk_text = 'BAJO' if risk_score < 30 else ('MEDIO' if risk_score < 60 else 'ALTO')
        
        html += f"""
    <div class="section">
        <h2>📊 Resumen Ejecutivo</h2>
        <div class="risk-score {risk_class}">{risk_score}</div>
        <h3 style="text-align: center;">Nivel de Riesgo: {risk_text}</h3>
        <p style="text-align: center; font-size: 1.1em; color: #666;">
            Esta puntuación representa el nivel de riesgo general identificado durante la auditoría.
            Una puntuación más alta indica mayores vulnerabilidades de seguridad.
        </p>
    </div>
"""
        
        # Reconnaissance Results
        html += self._generate_reconnaissance_section()
        
        # Security Headers
        html += self._generate_security_headers_section()
        
        # Vulnerabilities
        html += self._generate_vulnerabilities_section()
        
        # Recommendations
        html += self._generate_recommendations_section()
        
        html += """
    <div class="footer">
        <p><strong>AuditorTotal-Web</strong> by RF5</p>
        <p>Este informe es confidencial y destinado únicamente para uso interno de auditoría de seguridad.</p>
    </div>
</body>
</html>
"""
        
        # Write to file
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
            
        return output_path
    
    def _generate_reconnaissance_section(self):
        """Generate reconnaissance findings section"""
        recon = self.results.get('reconnaissance', {})
        
        html = """
    <div class="section">
        <h2>🔍 Reconocimiento y Recopilación de Información</h2>
        <p>
            La fase de reconocimiento es crucial para comprender la superficie de ataque del objetivo.
            Se identificaron los siguientes elementos que podrían ser utilizados en ataques más sofisticados.
        </p>
"""
        
        # Subdomains
        subdomains = recon.get('subdomains', [])
        if subdomains:
            html += f"""
        <div class="finding medium">
            <h3>🌐 Subdominios Descubiertos ({len(subdomains)})</h3>
            <p><strong>Riesgo:</strong> Cada subdominio representa un punto de entrada adicional que debe ser asegurado.</p>
            <table>
                <tr><th>Subdominio</th><th>Direcciones IP</th></tr>
"""
            for sub in subdomains[:10]:  # Show first 10
                ips = ', '.join(sub['ips'])
                html += f"<tr><td>{sub['subdomain']}</td><td>{ips}</td></tr>"
            html += "</table></div>"
            
        # Technology
        tech = recon.get('technology', {})
        if tech:
            html += """
        <div class="finding medium">
            <h3>🔬 Tecnologías Identificadas</h3>
            <p><strong>Riesgo:</strong> El conocimiento de las tecnologías utilizadas permite a los atacantes buscar vulnerabilidades específicas.</p>
"""
            html += f"<p><strong>Servidor:</strong> {tech.get('server', 'Unknown')}</p>"
            
            if tech.get('cms'):
                html += f"<p><strong>CMS:</strong> {', '.join(tech['cms'])}</p>"
            if tech.get('frameworks'):
                html += f"<p><strong>Frameworks:</strong> {', '.join(tech['frameworks'])}</p>"
            if tech.get('libraries'):
                html += f"<p><strong>Librerías JavaScript:</strong> {', '.join(tech['libraries'])}</p>"
                
            html += "</div>"
            
        # Common files
        files = recon.get('common_files', [])
        if files:
            html += f"""
        <div class="finding high">
            <h3>📂 Archivos y Directorios Sensibles Expuestos ({len(files)})</h3>
            <p><strong>Riesgo ALTO:</strong> La exposición de archivos sensibles puede revelar información crítica del sistema,
            credenciales, código fuente o permitir acceso no autorizado a áreas administrativas.</p>
            <table>
                <tr><th>Ruta</th><th>Código HTTP</th><th>Tamaño</th></tr>
"""
            for file in files[:15]:
                status_badge = 'badge-success' if file['status'] == 200 else 'badge-warning'
                html += f"""<tr>
                    <td>{file['path']}</td>
                    <td><span class="badge {status_badge}">{file['status']}</span></td>
                    <td>{file['size']} bytes</td>
                </tr>"""
            html += "</table></div>"
            
        html += "</div>"
        return html
    
    def _generate_security_headers_section(self):
        """Generate security headers analysis section"""
        sec = self.results.get('security_headers', {})
        
        html = """
    <div class="section">
        <h2>🔐 Análisis de Configuración de Seguridad</h2>
"""
        
        # Headers
        headers = sec.get('headers', {})
        if headers:
            missing_headers = [h for h, v in headers.items() if v == 'Missing']
            
            if missing_headers:
                html += f"""
        <div class="finding high">
            <h3>⚠️ Cabeceras de Seguridad Ausentes ({len(missing_headers)})</h3>
            <p><strong>Riesgo ALTO:</strong> Las cabeceras de seguridad HTTP son mecanismos de defensa esenciales
            contra diversos tipos de ataques web. Su ausencia deja la aplicación vulnerable.</p>
            <table>
                <tr><th>Cabecera</th><th>Estado</th><th>Impacto</th></tr>
"""
                
                impacts = {
                    'Content-Security-Policy': 'Permite ataques XSS y de inyección de código',
                    'Strict-Transport-Security': 'Vulnerable a ataques de degradación SSL/TLS',
                    'X-Frame-Options': 'Vulnerable a ataques de clickjacking',
                    'X-Content-Type-Options': 'Vulnerable a ataques de MIME sniffing',
                    'X-XSS-Protection': 'Reducción de protección contra XSS reflejado',
                    'Referrer-Policy': 'Posible fuga de información en URLs',
                    'Permissions-Policy': 'Sin control sobre APIs y características del navegador'
                }
                
                for header in missing_headers:
                    impact = impacts.get(header, 'Reducción de la postura de seguridad')
                    html += f"""<tr>
                        <td><strong>{header}</strong></td>
                        <td><span class="badge badge-danger">AUSENTE</span></td>
                        <td>{impact}</td>
                    </tr>"""
                    
                html += "</table></div>"
                
        # Cookies
        cookies = sec.get('cookies', [])
        if cookies:
            insecure_cookies = [c for c in cookies if not c['secure'] or not c['httponly']]
            
            if insecure_cookies:
                html += f"""
        <div class="finding medium">
            <h3>🍪 Cookies Inseguras ({len(insecure_cookies)})</h3>
            <p><strong>Riesgo MEDIO:</strong> Las cookies sin atributos de seguridad apropiados pueden ser
            interceptadas o accedidas por scripts maliciosos, permitiendo robo de sesiones.</p>
            <table>
                <tr><th>Cookie</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr>
"""
                for cookie in insecure_cookies:
                    secure_badge = 'badge-success' if cookie['secure'] else 'badge-danger'
                    httponly_badge = 'badge-success' if cookie['httponly'] else 'badge-danger'
                    samesite_value = cookie['samesite'] if cookie['samesite'] != 'Not Set' else 'No configurado'
                    
                    html += f"""<tr>
                        <td>{cookie['name']}</td>
                        <td><span class="badge {secure_badge}">{'Sí' if cookie['secure'] else 'No'}</span></td>
                        <td><span class="badge {httponly_badge}">{'Sí' if cookie['httponly'] else 'No'}</span></td>
                        <td>{samesite_value}</td>
                    </tr>"""
                    
                html += "</table></div>"
                
        # WAF Detection
        waf = sec.get('waf', {})
        if waf.get('detected'):
            html += f"""
        <div class="finding medium">
            <h3>🛡️ WAF/CDN Detectado</h3>
            <p><strong>Tipo:</strong> {waf['type']}</p>
            <p><strong>Nota:</strong> La presencia de un WAF es positiva, pero no garantiza protección completa.
            Es importante configurarlo correctamente y mantenerlo actualizado.</p>
        </div>
"""
        
        # Ports
        ports = self.results.get('ports', [])
        if ports:
            html += f"""
        <div class="finding medium">
            <h3>🔌 Puertos Abiertos ({len(ports)})</h3>
            <p><strong>Riesgo MEDIO:</strong> Cada puerto abierto representa un servicio potencialmente vulnerable.
            Se recomienda cerrar todos los puertos innecesarios.</p>
            <p><strong>Puertos detectados:</strong> {', '.join(map(str, ports))}</p>
        </div>
"""
        
        html += "</div>"
        return html
    
    def _generate_vulnerabilities_section(self):
        """Generate vulnerabilities section"""
        vuln = self.results.get('vulnerabilities', {})
        
        html = """
    <div class="section">
        <h2>🔥 Vulnerabilidades Detectadas</h2>
        <p>
            Las siguientes vulnerabilidades fueron identificadas mediante pruebas activas.
            Representan riesgos críticos que deben ser remediados inmediatamente.
        </p>
"""
        
        # XSS
        xss_findings = vuln.get('xss', [])
        if xss_findings:
            html += f"""
        <div class="finding critical">
            <h3>🚨 Cross-Site Scripting (XSS) - {len(xss_findings)} hallazgo(s)</h3>
            <p><strong>Riesgo CRÍTICO:</strong> Las vulnerabilidades XSS permiten a atacantes inyectar
            código JavaScript malicioso que se ejecuta en el contexto del usuario víctima. Esto puede
            resultar en robo de sesiones, captura de credenciales, defacement del sitio, o redirección
            a sitios maliciosos.</p>
            <p><strong>Impacto:</strong></p>
            <ul>
                <li>Robo de cookies de sesión y tokens de autenticación</li>
                <li>Captura de pulsaciones de teclas (keylogging)</li>
                <li>Modificación del contenido de la página</li>
                <li>Redirección a sitios de phishing</li>
            </ul>
            <table>
                <tr><th>Ubicación</th><th>Tipo</th><th>Payload</th></tr>
"""
            for finding in xss_findings:
                html += f"""<tr>
                    <td>{finding.get('url', 'N/A')}</td>
                    <td>{finding.get('type', 'N/A')}</td>
                    <td><code>{finding.get('payload', 'N/A')}</code></td>
                </tr>"""
                
            html += """</table>
            <div class="recommendation">
                <strong>Recomendación:</strong>
                <ul>
                    <li>Implementar validación y sanitización estricta de todas las entradas de usuario</li>
                    <li>Utilizar encoding contextual apropiado al mostrar datos de usuario</li>
                    <li>Implementar Content Security Policy (CSP) estricta</li>
                    <li>Usar frameworks que implementen auto-escaping por defecto</li>
                </ul>
            </div>
        </div>
"""
        
        # SQL Injection
        sqli_findings = vuln.get('sqli', [])
        if sqli_findings:
            html += f"""
        <div class="finding critical">
            <h3>🚨 Inyección SQL (SQLi) - {len(sqli_findings)} hallazgo(s)</h3>
            <p><strong>Riesgo CRÍTICO:</strong> Las vulnerabilidades de inyección SQL permiten a atacantes
            manipular consultas a la base de datos, potencialmente obteniendo acceso completo a todos los datos,
            modificando información, o ejecutando comandos en el servidor de base de datos.</p>
            <p><strong>Impacto:</strong></p>
            <ul>
                <li>Acceso completo a datos sensibles (usuarios, contraseñas, información personal)</li>
                <li>Modificación o eliminación de datos</li>
                <li>Bypass de autenticación</li>
                <li>Potencial ejecución de comandos del sistema operativo</li>
            </ul>
            <table>
                <tr><th>Ubicación</th><th>Parámetro</th><th>Evidencia</th></tr>
"""
            for finding in sqli_findings:
                html += f"""<tr>
                    <td>{finding.get('url', 'N/A')}</td>
                    <td>{finding.get('parameter', 'N/A')}</td>
                    <td>{finding.get('evidence', 'N/A')}</td>
                </tr>"""
                
            html += """</table>
            <div class="recommendation">
                <strong>Recomendación:</strong>
                <ul>
                    <li>Usar SIEMPRE consultas preparadas (prepared statements) o consultas parametrizadas</li>
                    <li>Implementar ORM (Object-Relational Mapping) cuando sea posible</li>
                    <li>Aplicar principio de mínimo privilegio en cuentas de base de datos</li>
                    <li>Validar y sanitizar todas las entradas de usuario</li>
                    <li>Implementar WAF con reglas específicas para SQLi</li>
                </ul>
            </div>
        </div>
"""
        
        # Authentication
        auth_findings = vuln.get('auth', [])
        if auth_findings:
            html += f"""
        <div class="finding high">
            <h3>🔑 Credenciales Débiles - {len(auth_findings)} hallazgo(s)</h3>
            <p><strong>Riesgo ALTO:</strong> El sistema utiliza credenciales predeterminadas o débiles que
            pueden ser fácilmente adivinadas por atacantes mediante ataques de fuerza bruta o diccionario.</p>
            <p><strong>Impacto:</strong></p>
            <ul>
                <li>Acceso no autorizado completo al sistema</li>
                <li>Compromiso total de la aplicación</li>
                <li>Posible escalación de privilegios</li>
            </ul>
            <div class="recommendation">
                <strong>Recomendación:</strong>
                <ul>
                    <li>Cambiar INMEDIATAMENTE todas las credenciales predeterminadas</li>
                    <li>Implementar política de contraseñas fuertes (mínimo 12 caracteres, complejidad)</li>
                    <li>Implementar autenticación multifactor (MFA/2FA)</li>
                    <li>Implementar rate limiting y bloqueo de cuenta tras intentos fallidos</li>
                    <li>Utilizar CAPTCHA en formularios de login</li>
                </ul>
            </div>
        </div>
"""
        
        if not (xss_findings or sqli_findings or auth_findings):
            html += """
        <div class="finding medium">
            <h3>✓ No se detectaron vulnerabilidades críticas evidentes</h3>
            <p>Las pruebas automatizadas no identificaron vulnerabilidades críticas evidentes.
            Sin embargo, esto no garantiza la ausencia de vulnerabilidades. Se recomienda realizar
            pruebas de penetración manuales exhaustivas y revisiones de código.</p>
        </div>
"""
        
        html += "</div>"
        return html
    
    def _generate_recommendations_section(self):
        """Generate recommendations section"""
        html = """
    <div class="section">
        <h2>✅ Recomendaciones Generales de Seguridad</h2>
        
        <div class="recommendation">
            <h3>1. Implementar Cabeceras de Seguridad HTTP</h3>
            <p>Configure todas las cabeceras de seguridad HTTP recomendadas:</p>
            <ul>
                <li><strong>Content-Security-Policy:</strong> Defina una política restrictiva para prevenir XSS</li>
                <li><strong>Strict-Transport-Security:</strong> Force HTTPS en todas las comunicaciones</li>
                <li><strong>X-Frame-Options:</strong> Previene clickjacking (use DENY o SAMEORIGIN)</li>
                <li><strong>X-Content-Type-Options:</strong> Establezca en "nosniff"</li>
            </ul>
        </div>
        
        <div class="recommendation">
            <h3>2. Asegurar Cookies de Sesión</h3>
            <ul>
                <li>Active el flag <strong>Secure</strong> en todas las cookies (solo transmisión HTTPS)</li>
                <li>Active el flag <strong>HttpOnly</strong> para prevenir acceso desde JavaScript</li>
                <li>Configure <strong>SameSite=Strict</strong> o SameSite=Lax para prevenir CSRF</li>
            </ul>
        </div>
        
        <div class="recommendation">
            <h3>3. Validación y Sanitización de Entradas</h3>
            <ul>
                <li>Valide TODAS las entradas de usuario en el servidor</li>
                <li>Use listas blancas en lugar de listas negras</li>
                <li>Implemente encoding contextual apropiado</li>
                <li>Nunca confíe en validaciones solo del lado del cliente</li>
            </ul>
        </div>
        
        <div class="recommendation">
            <h3>4. Gestión de Errores Segura</h3>
            <ul>
                <li>No exponga stack traces o mensajes de error detallados en producción</li>
                <li>Implemente páginas de error genéricas para usuarios</li>
                <li>Registre errores detallados solo en logs del servidor</li>
            </ul>
        </div>
        
        <div class="recommendation">
            <h3>5. Principio de Mínimo Privilegio</h3>
            <ul>
                <li>Limite permisos de cuentas de base de datos</li>
                <li>Restrinja acceso a archivos y directorios sensibles</li>
                <li>Desactive servicios y puertos innecesarios</li>
                <li>Implemente control de acceso basado en roles (RBAC)</li>
            </ul>
        </div>
        
        <div class="recommendation">
            <h3>6. Monitoreo y Auditoría Continua</h3>
            <ul>
                <li>Implemente logging centralizado de eventos de seguridad</li>
                <li>Configure alertas para actividades sospechosas</li>
                <li>Realice auditorías de seguridad periódicas</li>
                <li>Mantenga actualizado todo el software y dependencias</li>
            </ul>
        </div>
    </div>
"""
        return html


# ============================================================================
# GUI APPLICATION
# ============================================================================

class AuditorTotalGUI:
    """Main GUI application for AuditorTotal-Web"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("AuditorTotal-Web - Ultimate Pentest Web Swiss Army Knife")
        self.root.geometry("1200x800")
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        
        self.targets = []
        self.current_audit = None
        self.audit_thread = None
        
        self.setup_ui()
        
    def setup_ui(self):
        """Setup the user interface"""
        
        # Main container
        main_container = ttk.Frame(self.root, padding="10")
        main_container.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_container.columnconfigure(0, weight=1)
        main_container.rowconfigure(2, weight=1)
        
        # ===== INPUT PANEL =====
        input_frame = ttk.LabelFrame(main_container, text="🎯 Configuración del Objetivo", padding="10")
        input_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        input_frame.columnconfigure(1, weight=1)
        
        # Single URL input
        ttk.Label(input_frame, text="URL Objetivo:").grid(row=0, column=0, sticky=tk.W, padx=(0, 10))
        self.url_entry = ttk.Entry(input_frame, width=60)
        self.url_entry.grid(row=0, column=1, sticky=(tk.W, tk.E), padx=(0, 10))
        self.url_entry.insert(0, "https://example.com")
        
        # Load from file button
        ttk.Button(input_frame, text="📁 Cargar desde Archivo", 
                  command=self.load_urls_from_file).grid(row=0, column=2, padx=(0, 10))
        
        # Start audit button
        self.start_button = ttk.Button(input_frame, text="▶️ Iniciar Auditoría", 
                                       command=self.start_audit)
        self.start_button.grid(row=0, column=3)
        
        # Target list display
        ttk.Label(input_frame, text="Objetivos Cargados:").grid(row=1, column=0, sticky=tk.W, pady=(10, 0))
        self.targets_label = ttk.Label(input_frame, text="0 objetivos", foreground="gray")
        self.targets_label.grid(row=1, column=1, sticky=tk.W, pady=(10, 0))
        
        # ===== PROGRESS BAR =====
        progress_frame = ttk.Frame(main_container)
        progress_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(0, 10))
        progress_frame.columnconfigure(0, weight=1)
        
        self.progress_bar = Progressbar(progress_frame, mode='determinate', length=400)
        self.progress_bar.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=(0, 10))
        
        self.progress_label = ttk.Label(progress_frame, text="Esperando...")
        self.progress_label.grid(row=0, column=1)
        
        # ===== MAIN CONTENT AREA =====
        content_frame = ttk.Frame(main_container)
        content_frame.grid(row=2, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        content_frame.columnconfigure(0, weight=1)
        content_frame.rowconfigure(0, weight=1)
        
        # Notebook for tabs
        self.notebook = Notebook(content_frame)
        self.notebook.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Log tab
        log_frame = ttk.Frame(self.notebook)
        self.notebook.add(log_frame, text="📋 Registro de Actividad")
        
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)
        
        self.log_text = scrolledtext.ScrolledText(log_frame, wrap=tk.WORD, height=20)
        self.log_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        
        # Results tab
        results_frame = ttk.Frame(self.notebook)
        self.notebook.add(results_frame, text="📊 Resultados")
        
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(0, weight=1)
        
        self.results_text = scrolledtext.ScrolledText(results_frame, wrap=tk.WORD, height=20)
        self.results_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        
        # ===== ACTION BUTTONS =====
        button_frame = ttk.Frame(main_container)
        button_frame.grid(row=3, column=0, sticky=(tk.W, tk.E), pady=(10, 0))
        
        self.report_button = ttk.Button(button_frame, text="📄 Generar y Descargar Reporte", 
                                        command=self.generate_report, state='disabled')
        self.report_button.pack(side=tk.LEFT, padx=(0, 10))
        
        ttk.Button(button_frame, text="🗑️ Limpiar Resultados", 
                  command=self.clear_results).pack(side=tk.LEFT)
        
        # Initial log message
        self.log("=== AuditorTotal-Web by RF5 ===")
        self.log("Ultimate Pentest Web Swiss Army Knife")
        self.log("Listo para comenzar la auditoría.")
        self.log("")
        
    def log(self, message):
        """Add message to log"""
        self.log_text.insert(tk.END, f"{message}\n")
        self.log_text.see(tk.END)
        self.root.update_idletasks()
        
    def update_progress(self, value):
        """Update progress bar"""
        self.progress_bar['value'] = value
        self.progress_label['text'] = f"{value}% Completado"
        self.root.update_idletasks()
        
    def load_urls_from_file(self):
        """Load URLs from a text file"""
        filename = filedialog.askopenfilename(
            title="Seleccionar archivo de URLs",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                with open(filename, 'r') as f:
                    urls = [line.strip() for line in f if line.strip()]
                    
                self.targets = urls
                self.targets_label['text'] = f"{len(urls)} objetivo(s) cargado(s)"
                self.log(f"✅ Cargados {len(urls)} objetivo(s) desde {filename}")
                
            except Exception as e:
                messagebox.showerror("Error", f"Error cargando archivo: {str(e)}")
                
    def start_audit(self):
        """Start the security audit"""
        # Get target(s)
        single_url = self.url_entry.get().strip()
        
        if not single_url and not self.targets:
            messagebox.showwarning("Advertencia", "Por favor ingrese una URL o cargue un archivo de objetivos")
            return
            
        if single_url:
            targets_to_audit = [single_url]
        else:
            targets_to_audit = self.targets
            
        # Disable start button
        self.start_button['state'] = 'disabled'
        
        # Clear previous results
        self.results_text.delete(1.0, tk.END)
        
        # Start audit in separate thread
        self.audit_thread = threading.Thread(
            target=self.run_audit_thread,
            args=(targets_to_audit,),
            daemon=True
        )
        self.audit_thread.start()
        
    def run_audit_thread(self, targets):
        """Run audit in separate thread"""
        all_results = []
        
        for idx, target in enumerate(targets):
            self.log(f"\n{'='*60}")
            self.log(f"Auditando objetivo {idx + 1}/{len(targets)}: {target}")
            self.log(f"{'='*60}\n")
            
            auditor = WebAuditor(
                target,
                progress_callback=self.update_progress,
                log_callback=self.log
            )
            
            results = auditor.run_full_audit()
            
            if results:
                all_results.append(results)
                self.display_results(results)
                
        self.log(f"\n{'='*60}")
        self.log("✅ Auditoría completa finalizada")
        self.log(f"{'='*60}\n")
        
        # Store results for report generation
        self.current_audit = all_results
        
        # Re-enable buttons
        self.root.after(0, lambda: self.start_button.configure(state='normal'))
        self.root.after(0, lambda: self.report_button.configure(state='normal'))
        
    def display_results(self, results):
        """Display audit results in the results tab"""
        output = f"\n{'='*60}\n"
        output += f"RESULTADOS PARA: {results['target']}\n"
        output += f"{'='*60}\n\n"
        
        output += f"🎯 PUNTUACIÓN DE RIESGO: {results['risk_score']}/100\n"
        risk_level = "BAJO" if results['risk_score'] < 30 else ("MEDIO" if results['risk_score'] < 60 else "ALTO")
        output += f"   Nivel de Riesgo: {risk_level}\n\n"
        
        # Reconnaissance summary
        recon = results.get('reconnaissance', {})
        output += "📡 RECONOCIMIENTO:\n"
        output += f"   - Subdominios encontrados: {len(recon.get('subdomains', []))}\n"
        output += f"   - Archivos sensibles: {len(recon.get('common_files', []))}\n"
        output += f"   - CMS detectado: {', '.join(recon.get('technology', {}).get('cms', ['Ninguno']))}\n\n"
        
        # Security issues
        sec = results.get('security_headers', {})
        headers = sec.get('headers', {})
        missing = [h for h, v in headers.items() if v == 'Missing']
        output += f"🔐 CABECERAS DE SEGURIDAD:\n"
        output += f"   - Cabeceras ausentes: {len(missing)}\n"
        
        if missing:
            for h in missing[:5]:
                output += f"     • {h}\n"
                
        output += "\n"
        
        # Vulnerabilities
        vuln = results.get('vulnerabilities', {})
        xss_count = len(vuln.get('xss', []))
        sqli_count = len(vuln.get('sqli', []))
        auth_count = len(vuln.get('auth', []))
        
        output += "🔥 VULNERABILIDADES:\n"
        if xss_count:
            output += f"   ⚠️ XSS: {xss_count} vulnerabilidad(es) encontrada(s)\n"
        if sqli_count:
            output += f"   ⚠️ SQLi: {sqli_count} vulnerabilidad(es) encontrada(s)\n"
        if auth_count:
            output += f"   ⚠️ Credenciales débiles: {auth_count} encontrada(s)\n"
            
        if not (xss_count or sqli_count or auth_count):
            output += "   ✓ No se detectaron vulnerabilidades críticas evidentes\n"
            
        output += "\n"
        
        # Ports
        ports = results.get('ports', [])
        if ports:
            output += f"🔌 PUERTOS ABIERTOS: {len(ports)}\n"
            output += f"   {', '.join(map(str, ports[:10]))}\n\n"
            
        self.results_text.insert(tk.END, output)
        self.results_text.see(tk.END)
        
    def generate_report(self):
        """Generate and save HTML report"""
        if not self.current_audit:
            messagebox.showwarning("Advertencia", "No hay resultados de auditoría para generar reporte")
            return
            
        # Ask for save location
        filename = filedialog.asksaveasfilename(
            title="Guardar Reporte",
            defaultextension=".html",
            filetypes=[("HTML files", "*.html"), ("All files", "*.*")]
        )
        
        if filename:
            try:
                # Generate report for first target (in multi-target scenario, you'd generate multiple)
                results = self.current_audit[0]
                generator = ReportGenerator(results)
                report_path = generator.generate_html_report(filename)
                
                self.log(f"✅ Reporte generado exitosamente: {report_path}")
                messagebox.showinfo("Éxito", f"Reporte generado exitosamente:\n{report_path}")
                
            except Exception as e:
                self.log(f"❌ Error generando reporte: {str(e)}")
                messagebox.showerror("Error", f"Error generando reporte: {str(e)}")
                
    def clear_results(self):
        """Clear all results and logs"""
        self.log_text.delete(1.0, tk.END)
        self.results_text.delete(1.0, tk.END)
        self.current_audit = None
        self.targets = []
        self.targets_label['text'] = "0 objetivos"
        self.progress_bar['value'] = 0
        self.progress_label['text'] = "Esperando..."
        self.report_button['state'] = 'disabled'
        
        self.log("=== AuditorTotal-Web by RF5 ===")
        self.log("Resultados limpiados. Listo para nueva auditoría.")


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    """Main application entry point"""
    root = tk.Tk()
    app = AuditorTotalGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
