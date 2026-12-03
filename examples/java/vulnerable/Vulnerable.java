import java.io.ObjectInputStream;
import java.sql.Statement;
import javax.xml.parsers.DocumentBuilderFactory;

class Vulnerable {
    Object deserialize(ObjectInputStream input) throws Exception {
        return input.readObject();
    }

    void query(Statement statement, String userInput) throws Exception {
        statement.executeQuery("SELECT * FROM users WHERE name='" + userInput + "'");
    }

    void parse(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.newDocumentBuilder().parse(xml);
    }
}
