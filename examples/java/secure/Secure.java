import java.sql.Connection;
import java.sql.PreparedStatement;

class Secure {
    void query(Connection connection, String userInput) throws Exception {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT * FROM users WHERE name = ?")) {
            statement.setString(1, userInput);
            statement.executeQuery();
        }
    }
}
