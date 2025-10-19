package multitenant.authentication.application.totp;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.WriterException;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import org.springframework.stereotype.Service;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Base64;

/**
 * QR 코드 생성 서비스
 *
 * <p>TOTP URI를 QR 코드 이미지로 변환합니다.</p>
 *
 * @since Phase 2
 */
@Service
public class QrCodeService {

    private static final int DEFAULT_SIZE = 300;

    /**
     * QR 코드를 Data URI 형식으로 생성
     *
     * @param contents QR 코드에 포함할 내용 (OTP Auth URI)
     * @return Base64 인코딩된 PNG 이미지 Data URI
     */
    public String generateDataUri(String contents) {
        try {
            BitMatrix matrix = new QRCodeWriter().encode(contents, BarcodeFormat.QR_CODE, DEFAULT_SIZE, DEFAULT_SIZE);
            BufferedImage image = MatrixToImageWriter.toBufferedImage(matrix);
            ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
            ImageIO.write(image, "PNG", outputStream);
            String base64 = Base64.getEncoder().encodeToString(outputStream.toByteArray());
            return "data:image/png;base64," + base64;
        } catch (WriterException | IOException e) {
            throw new IllegalStateException("Failed to generate QR code image", e);
        }
    }
}
