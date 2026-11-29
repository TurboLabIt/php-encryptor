<?php
namespace TurboLabIt\Encryptor\tests;

use PHPUnit\Framework\TestCase;
use SensitiveParameterValue;
use TurboLabIt\Encryptor\EncryptionException;
use TurboLabIt\Encryptor\Encryptor;


/**
 * A stack trace that carries the arguments of each call (zend.exception_ignore_args off, as on a dev box, and then in a
 * debug error page or a logged trace) must never print the secret key: the constructor's $secretKey is
 * #[\SensitiveParameter], so PHP puts a SensitiveParameterValue in its place
 */
class SecretKeyTraceTest extends TestCase
{
    private string|false $ignoreArgs = false;


    #[\Override]
    protected function setUp() : void
    {
        $this->ignoreArgs = ini_set('zend.exception_ignore_args', '0');
    }


    #[\Override]
    protected function tearDown() : void
    {
        if( $this->ignoreArgs !== false ) {
            ini_set('zend.exception_ignore_args', $this->ignoreArgs);
        }
    }


    public function testTheSecretKeyIsHiddenFromStackTraces() : void
    {
        // an empty key is the only way out of the constructor with an exception; the attribute hides any value
        try {
            new Encryptor('');
            $this->fail('An empty key must be refused');

        } catch(EncryptionException $ex) {

            $frame = $ex->getTrace()[0];
            $this->assertSame([Encryptor::class, '__construct'], [$frame['class'], $frame['function']]);
            $this->assertArrayHasKey('args', $frame, 'The trace must carry the arguments, or this test proves nothing');
            $this->assertInstanceOf(SensitiveParameterValue::class, $frame['args'][0]);
        }
    }
}
