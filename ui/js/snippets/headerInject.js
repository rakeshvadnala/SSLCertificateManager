var sslcmUrl = SailPoint.CONTEXT_PATH + "/plugins/pluginPage.jsf?pn=SSLCertificateInventory";
jQuery(document).ready(function () {
  jQuery('ul.navbar-right li:first').before(
    '<li class="dropdown"><a href="' + sslcmUrl + '" tabindex="0" role="menuitem" title="SSL Certificate Manager">' +
    '<i role="presentation" class="fa fa-lock fa-lg"></i></a></li>');
});
