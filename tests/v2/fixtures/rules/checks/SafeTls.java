import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;
import org.apache.http.conn.ssl.DefaultHostnameVerifier;

public class SafeTls {
    X509TrustManager delegating(X509TrustManager delegate) {
        return new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }
            public void checkClientTrusted(X509Certificate[] certs, String authType) throws CertificateException {
                delegate.checkClientTrusted(certs, authType);
            }
            public void checkServerTrusted(X509Certificate[] certs, String authType) throws CertificateException {
                delegate.checkServerTrusted(certs, authType);
            }
        };
    }

    Object defaultVerifier() {
        return new DefaultHostnameVerifier();
    }
}
