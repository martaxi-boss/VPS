"""Private scope of the single authorized Casais refill outside the schedule."""
import datetime, fcntl, gzip, hashlib, json, os, pathlib, pwd, subprocess, sys
CERT="-----BEGIN CERTIFICATE-----\nMIIEUzCCArugAwIBAgIUPdS7C7sqOK/1UEoRwabxcOnKlxEwDQYJKoZIhvcNAQEL\nBQAwOTE3MDUGA1UEAwwuU2V2ZWxvcmEgY2F0ZWdvcnkgdmFjYW5jeSByZXZpZXcg\nb25seSAyMDI2MTIzMDAeFw0yNjEyMzAxNDU3MjVaFw0yNjEyMzExNDU3MjVaMDkx\nNzA1BgNVBAMMLlNldmVsb3JhIGNhdGVnb3J5IHZhY2FuY3kgcmV2aWV3IG9ubHkg\nMjAyNjEyMzAwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAwggGKAoIBgQCTGSUToOg1\nnBwg5lkOHQTu6ugQAzfzhH5orubufPj0xv9xuCBSAaWDeyOXQrDWM+vE1xz9RCVq\nPYELD3k6Js1UcO3b4hB0sIqeST/1fH4swgCM3BR3eir9YZ6KH67rxPNsgt1TD48g\neFunz71ikQAgLr+Twvq5xe8jKEKD5/u9FnXoUZ5t0kb0chlEcNqizbOXgMasd5Z2\n7Xs2IyXQeIfK/W/lPOyNKTazOHjg+5mzXnV5QoyJvLFAtooLUrfxj0+IgPbEDbbG\nfLd3UyakUkyQvhdeIBdUQiqIlDbLsA/hurk4bQGn/DLGniBD4xfaW/yINhR9xN0z\n83odAsd0shwFX3eWlEuJrhvzcB8qu9oh5Lgb1iU2lah8S6gMFDTw+Aq1qIfls8i5\nT6Uh5WXlN7IZDD+Xw0kTwx8cfumn9n7CpoMtGJKm+ELjREyJZUO18C4nA5+KmMEG\nbWbZUa9gSr81maZgcNI+DBzzSv9CPP4SL1LcPfQDUHGxu+BiIoNshOsCAwEAAaNT\nMFEwHQYDVR0OBBYEFCMefgSXaEZey27mnpzvYZGR+rVtMB8GA1UdIwQYMBaAFCMe\nfgSXaEZey27mnpzvYZGR+rVtMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQEL\nBQADggGBABPge4vJeVjuUkALjExRApfS5xJqfCg1cAyuFbsH0bzstSJ+KjFcznGI\nqV2Ag78o/ZyF7rPtAIyNbFQYEnwOWR0FvfNypE2txjSBfl0IoF9hsvnsMiY7LYS1\nyHEuTOUrj7c/pnY8Q8ft5FowYoCWGA2ui+4E1MtDkbg1C8STqBTohRhqkq7w88QR\nYc+v0EXI/vypaI9xR5tf4nyH/BvatX7prWi9tFz0im8t/1PmPxCH1Pu1dKZWXMFL\nIopA0R4aY+E3g6VtCwxModwyfWHjGKQCYKEecljalNQ8osOxBPU/jvHSXR9giBkq\nYRJM3mP9UKOCnFPSkfnuIrmjUb4RoiAZ9Vi7NrUPclFC66YE8c6XWDS1BDJ1bUse\n9IcBc5wx044ToS6CG22J0XfcxrIFSjqYXF8uWIN2g0fg/8MX8dyQLO7mIbYSopka\nrvCDlOYF7Eco4hAEGrDXDAfq5RwrWztxdf1EKg00HVTVptvdsPUS0Zgy/DZecYW3\nclzT9ltEgA==\n-----END CERTIFICATE-----\n".encode()
base=pathlib.Path("/srv/projects/Sexshop")
def check(v):
    if not v:raise ValueError("not_proven")
def seal(data):
    check(0<len(data)<=1024*1024 and hashlib.sha256(CERT).hexdigest()=="cdcda8b3f18f5b0f472d5a12039d825bb99ee3a799e875fa79d944957a5d8483")
    fd=os.memfd_create('review')
    try:
        os.write(fd,CERT);os.lseek(fd,0,0)
        return subprocess.run(['/usr/bin/openssl','cms','-encrypt','-binary','-outform','DER','-aes-256-gcm','-recip','/proc/self/fd/'+str(fd),
            '-keyopt','rsa_padding_mode:oaep','-keyopt','rsa_oaep_md:sha256'],pass_fds=(fd,),capture_output=True,check=True,timeout=10,input=gzip.compress(data)).stdout
    finally:os.close(fd)
def once(js):
    check(os.geteuid()==pwd.getpwnam('ubuntu').pw_uid)
    now=datetime.datetime.now(datetime.timezone.utc).isoformat()
    check('2026-12-30T14:56:30'<=now<'2026-12-30T15:56:30')
    check((base/'current').readlink()==pathlib.Path('releases/0eea60bc552aa86cc0c03f44e5ffb47ae86ce3b6/app'))
    lock=base/'infra/.supplier-alignment.lock'
    check(lock.is_file() and lock.resolve()==lock)
    with lock.open("rb") as h:
        fcntl.flock(h,fcntl.LOCK_SH|fcntl.LOCK_NB)
        for f in ('sync-vivelavita.mjs','parse-csv.mjs','vivelavita-selection-policy.mjs','vivelavita-selection.json','check-vivelavita-health.mjs'):
            p=base/'scripts'/f
            check(p.resolve()==p and p.is_file() and p.read_bytes()==((base/'current').resolve().parent/'ops'/f).read_bytes())
        out=subprocess.run([str(base/'runtimes/node26/node'),'--input-type=module','-','--live-once'],capture_output=True,check=True,
             input=js,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},cwd=str(base),timeout=105).stdout
        doc=json.loads(out)
        check(len(doc['selected'])<=2 and len(doc['review'])<=10 and doc['sourceHash']=='d1b486c3547157da5eddbe44eee2558810e2ea9f87469c0e52b872f39a779e07')
        sys.stdout.buffer.write(seal(out))
