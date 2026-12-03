import java.io.ObjectInputStream;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import org.xml.sax.InputSource;
import java.io.StringReader;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.net.ssl.X509TrustManager;

class Vulnerable {
    Object deserialize(ObjectInputStream input) throws Exception {
        return input.readObject();
    }

    void query(Statement statement, HttpServletRequest request) throws Exception {
        String userInput = request.getParameter("name");
        String query = "SELECT * FROM users WHERE name='" + userInput + "'";
        statement.executeQuery(query);
    }

    void parse(HttpServletRequest request) throws Exception {
        String xml = request.getParameter("xml");
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
    }

    void run(HttpServletRequest request) throws Exception {
        String runtimeCommand = request.getParameter("runtimeCommand");
        Runtime.getRuntime().exec(runtimeCommand);
        String userCommand = request.getParameter("command");
        String command = "echo " + userCommand;
        new ProcessBuilder("sh", "-c", command).start();
    }

    String redirect(String target) {
        return "redirect:" + target;
    }
}

class TrustAll implements X509TrustManager {
    public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
    public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) { }
    public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) { }
}
