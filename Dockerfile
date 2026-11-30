FROM ubuntu

ADD https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb /tmp/ms.deb

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates /tmp/ms.deb \
 && apt-get update \
 && apt-get install -y --no-install-recommends powershell \
 && rm -rf /var/lib/apt/lists/* /tmp/ms.deb \
 && install -d -o ubuntu -g ubuntu /app/output

WORKDIR /app
COPY Check-Sites.ps1 urls.txt ./

ENTRYPOINT ["pwsh", "-NoLogo", "-NoProfile", "-File", "/app/Check-Sites.ps1"]