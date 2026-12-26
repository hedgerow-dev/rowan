import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;
import org.apache.http.conn.ssl.NoopHostnameVerifier;
import org.apache.http.conn.ssl.TrustAllStrategy;

public class TlsVerifyOff {
    X509TrustManager trustAll() {
        return new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            public void checkClientTrusted(X509Certificate[] certs, String authType) {}
            public void checkServerTrusted(X509Certificate[] certs, String authType) {} // expect: check
        };
    }

    Object noopVerifier() {
        return NoopHostnameVerifier.INSTANCE; // expect: check
    }

    Object trustAllStrategy() {
        return new TrustAllStrategy(); // expect: check
    }
}
