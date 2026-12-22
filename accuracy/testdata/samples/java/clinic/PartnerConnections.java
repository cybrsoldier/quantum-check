package org.example.clinic;

import java.io.IOException;
import java.net.http.HttpClient;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.logging.Logger;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/** Connections from the clinic to hospitals and to the older devices on the ward. */
public final class PartnerConnections {

    private static final Logger LOG = Logger.getLogger("partners");

    private final SSLContext context;

    public PartnerConnections(KeyManager[] clinicKeys) throws GeneralSecurityException {
        this.context = SSLContext.getInstance("TLSv1.3");
        this.context.init(clinicKeys, null, null);
    }

    public HttpClient hospitalClient() {
        SSLParameters parameters = new SSLParameters();
        parameters.setProtocols(new String[] {"TLSv1.3"});
        parameters.setCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"});
        parameters.setNamedGroups(new String[] {"x25519", "secp384r1"});
        return HttpClient.newBuilder()
                .sslContext(context)
                .sslParameters(parameters)
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    /** The infusion pumps were built in 2011 and get no new firmware. */
    public SSLSocket pumpSocket(String host) throws IOException {
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(host, 8443);
        socket.setEnabledProtocols(new String[] {"TLSv1", "TLSv1.2"});
        socket.startHandshake();
        if ("TLSv1".equals(socket.getSession().getProtocol())) {
            LOG.info(() -> "Pump " + host + " still needs the old protocol");
        }
        return socket;
    }
}
