# Pasif LDAP/RMI gozlemci icin minimal imaj.
FROM python:3.12-slim
WORKDIR /app
COPY fake_ldap_listener.py .
# Ek bagimlilik yok (yalnizca standart kutuphane).
EXPOSE 1389 389 1099
CMD ["python", "fake_ldap_listener.py"]
