function htmlDecodeJQ (str) {
  if (typeof str == "string") {
    var div = document.createElement("div");
    div.innerHTML = str;
    str = div.innerText || div.textContent || "";
    return str;
  } else {
    return str;
  }
}

const filterMapFun = {
  "mobile/resetPwd/v3/resetPwdInPhone": (str) => {
    const reg = /("analysisMessage":)"{(.*?)}"/
    const newStr = str.replace(reg, `$1{$2}`)
    return newStr;
  },
  "portal/securitycenter/commonProblemsForGlobal": () => {
    const lang = (window.languageCode || "").toLowerCase();
    //新增机翻语种：精确匹配直接通过
    const LangMapConfig = ["ar-eg", "en-gb", "fi-fi", "fr-fr", "de-de", "hu-hu", "it-it", "es-es", "es-us", "tr-tr", "ms-my", "zh-tw", "zh-hk", "cs-cz", "ro-ro", "sr-sp", "th-th"];
    if (LangMapConfig.indexOf(lang) >= 0) {
      window.languageCode = lang;
    } else if (lang.startsWith("zh") || lang.endsWith("cn")) {
      window.languageCode = "zh-cn";
    } else if (lang.startsWith("ru")) {
      window.languageCode = "ru-ru";
    } else {
      window.languageCode = "en-us";
    }
  },
  "mobile/securitycenter/commonProblemsForGlobal": () => {
    const lang = window.languageCode;
    if(window.currentSiteID=='1'){
      const CNLangMapConfig = ["bo-cn", "en-us", "ug-cn", "zh-cn", "zh-hk", "zh-tw"];
      const isCNLang = CNLangMapConfig.indexOf(lang) >= 0;
      if (!isCNLang) {
        window.languageCode = "en-us";
      }
    }
  }

  // 海外Wap端注册页面
  // "mobile/userRegister/vueRegister":(str)=>{
  //   const reg = /("agreementContents":)"{(.*?)}"/
  //   const newStr = str.replace(reg, `$1{$2}`)
  //   return newStr;
  // }
}

function hnidConfigFilterFun (hnidConfigString) {
  const filterFun = filterMapFun[APP_PAGE_KEY];
  if (typeof filterFun === 'function') {
    return filterFun(hnidConfigString) || hnidConfigString;
  }
  return hnidConfigString;
}


var hnidConfig = {
  __hasLoad: false
};
try {
  hnidConfig = JSON.parse(hnidConfigFilterFun(hnidConfigString));
  for (var key in hnidConfig) {
    if (typeof hnidConfig[key] === 'string') {
      hnidConfig[key] = htmlDecodeJQ(hnidConfig[key]);
    }
  }
  hnidConfig.__hasLoad = true;
} catch (error) {
  console.error(error);
}


